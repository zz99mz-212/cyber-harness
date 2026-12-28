# ADR-0047: Strict `receipt.v3` Validation, Experiment Receipts, SHACL Core, and Honest MCP Surface

- **Date:** 2026-12-22
- **Status:** Accepted (validators/parsers + tests observed; live server/replication receipts pending)
- **Deciders:** Architecture / Metrology / Interop
- **Confidence:** medium
- **Supersedes:** none (Plan 11 §2, Plan 17 §5.1, Plan 23, Plan 38)

## Context

Plan `11` §2 defines one canonical `receipt.v3`, but without a strict validator any producer could omit a block, relabel a `v2` document, emit bare `GREEN`, or self-grade. Plan `38` needs believable validation receipts, a `prereg.toml` digest and a proof-level ladder that cannot promote synthetic probes to external proof. Plan `17` needs a closed SHACL subset that rejects out-of-subset shapes rather than vacuously accepting them. Plan `23`'s MCP surface must advertise only tools that execute or return typed errors. In addition, `include/cyber/pipeline.hpp` still defaulted a receipt field to `v2` and derived the decode cap implicitly; both were corrected to the v3 schema/window-derived cap (API breaks recorded here).

## Options considered

1. **Strict validators and parsers that fail closed with typed `NODATA`/error detail (chosen).** One `cyber.receipt.v3` validator/sealer, one validation-receipt state machine, one closed SHACL core subset, and one MCP JSON-RPC dispatch/test surface.
2. **Loose schema checks and silent defaults.** Rejected — allows schema drift, self-grading, and vacuous shape conformance.
3. **Wait for upstream libraries (SHACL/SPARQL, TOML/JSON).** Rejected — breaks hermetic C++23 stack and leaves no executable check.

## Decision

- **Canonical receipt v3:** `include/cyber/receipt_v3.hpp` and `src/metrology/receipt_v3.cpp` implement `cyber::metrology::validate_receipt_v3`, `canonical_receipt_v3_body`, `build_receipt_v3`, `seal_receipt_v3`, `receipt_v3_body_sha256`. They require exact schema `cyber.receipt.v3` (refusing `v2`), every required block present as object or typed `NODATA:<reason>` (bare NODATA refused), `producer_plane != judge_plane`, 64-hex digests, 40-hex git rev for strict provenance, canonical field order/digest check, HMAC only inside `signature`, and refusal of unknown top-level fields.
- **Experiment validation:** `include/cyber/experiment_validation.hpp` and `src/metrology/experiment_validation.cpp` implement `parse_prereg_toml`/`load_prereg_file`/`prereg_digest`, the 8-property believable validation receipt (`ValidationReceipt`, `validate_validation_receipt`, `verify_validation_receipt_json`), `ProofLevel` ladder defaulting to `N0_SCHEMA_ONLY`/`NODATA:replication-not-collected`, deterministic canary battery, and WAL persistence helpers via `include/cyber/frontier_wal.hpp` (companion `frontier.db`). Multi-team replication is `include/cyber/replication_protocol.hpp` (`cyber.replication_protocol.v1`: pre-registration SHA, independent teams/hosts, producer != judge, deterministic manifest).
- **Pipeline schema/API evolution:** `include/cyber/pipeline.hpp` defines `kReceiptSchema = "cyber.receipt.v3"`, defaults `ReceiptV2::schema` to the v3 schema string (old `cyber.receipt.v2` default removed), exposes `validate_receipt_v3_json`, and extends `decode_candidate_stream(cand, max_think_tokens=0, window_tokens=0)` so a zero cap derives from the model window. These are deliberate recorded API breaks (also evidenced by `docs/adr/api-baseline.txt` diff and ADR reference).
- **SHACL core:** `include/cyber/shacl.hpp` and `src/kg/shacl.cpp` implement a deliberately closed SHACL subset over `include/cyber/rdf.hpp` triples/quads (`targetClass`/`targetNode`, `path`, `datatype`, `class`, `minCount`/`maxCount`, `or`, `node`, nested `property`); out-of-subset shapes and vacuous constraint-less shapes fail closed, and the data graph is never mutated.
- **MCP surface:** `src/surfaces/cyber_mcp.cpp` (with `include/cyber/mcp_client.hpp` and `config/mcp_tools.v3.json`) implements JSON-RPC dispatch where every advertised tool executes or returns a typed error; malformed input is protocol error, not silent success. Evidence tests live in `tests/test_mcp_and_chat.cpp`.

## Consequences

- **Positive:** One receipt schema is enforced in code, not prose; v2 relabeling and self-grading fail; prereg/proof levels cannot be silently promoted; SHACL refuses unsupported shapes; MCP hidden-success paths are testable. The two API breaks are explicit and documented.
- **Negative:** No external SPARQL/SHACL coverage beyond the closed core subset; TOML parser is bounded; receipt validation is structural/cryptographic, not a semantic proof; live MCP/certify runs are pending.
- **Backout:** Keep `receipt_v3` as a read-only validator, fall back to v2 emitters only via a new superseding ADR and migration, and disable the SHACL validator with typed `NODATA:shacl-disabled`.

## Evidence

- `include/cyber/receipt_v3.hpp`, `src/metrology/receipt_v3.cpp`, `tests/test_receipt_v3.cpp`. Local observed run: `./build/test_receipt_v3` → `receipt_v3 tests: PASS`, rc 0.
- `include/cyber/experiment_validation.hpp`, `src/metrology/experiment_validation.cpp`, `tests/test_experiment_validation.cpp`. Local observed run: `./build/test_experiment_validation` → `SUMMARY passed=7 failed=0`, rc 0.
- `include/cyber/shacl.hpp`, `src/kg/shacl.cpp`, `tests/test_shacl.cpp`. Local observed run: `./build/test_shacl` → `14 passed, 0 failed`, rc 0.
- `include/cyber/pipeline.hpp`, `src/control/autonomous_pipeline.cpp`, `src/surfaces/cyber_mcp.cpp`, `include/cyber/mcp_client.hpp`, `config/mcp_tools.v3.json`, `tests/test_mcp_and_chat.cpp`.
- `include/cyber/replication_protocol.hpp`, `src/metrology/replication_protocol.cpp`, `tests/test_replication_protocol.cpp`.
- Plans: `11` §2, `17` §5.1, `23`, `38` (`REQ-38-*`), `46` (`REQ-CC-17` independent judge).
- Live server, replication and SHA-bound receipts remain `TARGET` / `NODATA:not-verified-in-this-recon`.
