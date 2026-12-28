# Architecture

This document describes the structure that exists in the tree today. It is a
map, not a promise: when documentation and code disagree, the code wins; when
a plan and a receipt disagree, the receipt wins.

## Modular monolith

`cyber-harness` ships as one microkernel shared library (`libcyber_harness.so`)
plus thin executables:

- `cyberd` — persistent daemon and autonomous pipeline supervisor
- `cyber` — operator CLI
- `cyber-mcp` — JSON-RPC 2.0 MCP server exposing `harness_*` tools
- Avalonia cockpit (`gui/avalonia`, `CyberMissionControl`) and C++ UI kit
  (`gui/cyberui`)

The architecture is a **modular monolith with eleven authority planes L0–L10**
(see [ADR-0001](adr/0001-modular-monolith-eleven-planes.md)). Planes are
in-process authority seams, not network services. A subsystem belongs to one
plane; the source tree mirrors that partition. Receipts name producer and judge
planes using labels such as `L4_INFERENCE`, `L5_METROLOGY`, `L5_JUDGE`, and
`L5_VERIFY`; the plane registry and cut-wire contracts live in
`include/cyber/contracts.hpp` and `src/metrology/contract_registry*.inc`.

Keeping one library and one process boundary preserves three invariants that
would be weakened by splitting into services: a single SQLite WAL writer, a
single signed-command path, and one compiled cut-wire/capability authority.

## Directory map

### Core and storage

| Path | Responsibility |
|---|---|
| `src/core/` | Core primitives, hardware capability detection and ISA dispatch (`hardware.cpp`), capability registry/self-check (`capability.cpp`), wiring conformance, resource/platform helpers, safe filesystem, temporal primitives, replay tape, auth signing, domain-pack loading, sovereign attestation, tiered memory. |
| `src/storage/` | SQLite WAL engine and control-ledger writer (`wal_engine.cpp`), frontier WAL store, PCSR graph, chunk store. |
| `include/cyber/harness_abi.h` | Stable C ABI (`CYBER_HARNESS_ABI_VERSION` 2.0), ABI negotiation, telemetry frame layouts (v1 and v2), status codes. |

### Control, cognition, and knowledge

| Path | Responsibility |
|---|---|
| `src/control/` | The largest subsystem: CPN FSM/dual-engine control, admission, governors, leases/commit, autonomous pipeline, target oracle, conversation and chat, belief state, bridge elicitation, experiment receipts, homeostatic governor, sheaf/EFE forager, meta-orchestrator, context manager, sessions/DAG, workflows, tunables, provider transport, self-model, capability adoption, sealing, patch/repair, and more. |
| `src/cognitive/` | Frontier CPU kernels and experimental mechanisms, causality and counterfactual bisect, e-graph arena, discovery, embedding bridges, model lab, dimensionality geometry, context-turn OS, full-weight mobilization, tensor-train/braid invariants. |
| `src/kg/` | Knowledge graph and ingestion: AST/plan ingestors, macro architecture graph, live lattice, tesseract root, RDF/SPARQL/SHACL projections, transfer ledger, cellular sheaf, gap ledger, workspace evaluation, concept mining, entropy ratchet. |
| `src/uscwm/` | Universal source-code/workspace model: CAS-v3, flat UAST, CFG/DFG, build topology, cache locality, clone engine, community drift, change coupling, diffusion closure, saturation pool, online HNSW, fusion hub. |
| `src/adapter/` | Project adapter, workspace indexer, agent-DB ingest, agent history, memory query, self-index parity. |
| `src/reason/` | Reasoning engine, relation vocabulary, perspective synthesis, discovery engines. |
| `src/physics_latent/` | Latent physics field (`syntergic_field.cpp`). |

### Verification, security, and operations

| Path | Responsibility |
|---|---|
| `src/metrology/` | Evidence machinery: receipts, certification v1/v2, contract and cut-wire registry, independent verification, ISO benchmark, experiment validation, kill-gate registry, replication protocol, anti-slop sieve, fuzz/property oracles, bridge judge/certify, crossed variance, link prediction, plan audit. |
| `src/fortress/` | Rights and safety enforcement: airlock, secret/shape scanner, instruction guard, SBOM/CVE matching, fortress engines. |
| `src/sandbox/` | Landlock sandbox implementation. |
| `src/hw/` | PMU feedback and an SO_PEERCRED-verified hardware-QoS helper client. |
| `src/fleet/` | Provider registry and pool, model fingerprint/isomorphism/profile, LM Studio and legacy SubQ client code, universal IR, amplifier/levi routing helpers. |
| `src/upgrade/` | Staged self-upgrade, disaster-recovery drill, side-chat support. |
| `src/transfer/` | Clean-room transfer ledger and polyglot synthesis. |
| `src/net_search/` | Web research and foundry satellite, including an AVX2 set-intersection kernel behind runtime attestation. |
| `src/mesh/` | Single-authority federated mesh primitives. |
| `src/license/` | License spin-out support. |

### Surfaces and UI

| Path | Responsibility |
|---|---|
| `src/surfaces/cyberd.cpp` | Daemon entry point, mode/flag parsing, control loop, pipeline cycle driver, self-check surface. |
| `src/surfaces/cyber_cli.cpp` | CLI entry point and command dispatch. |
| `src/surfaces/cyber_mcp.cpp` | MCP server, tool catalog, transports (stdio/UDS/HTTP/TLS), receipts, self-check surface. |
| `src/surfaces/harness_abi.cpp` | Exported C ABI implementation and telemetry ring support. |
| `src/surfaces/cockpit_bridge.cpp` | Snapshot/panel bridge consumed by the cockpit. |
| `src/surfaces/event_fabric.cpp` | Wait-free event fabric. |
| `src/surfaces/mcp_client.cpp` | MCP client support. |
| `src/cli/` | Additional CLI command modules (certification v2, frontier and surface commands). |
| `gui/avalonia/` | .NET 10 / Avalonia 12 cockpit `CyberMissionControl`, interop readers, view models, services, controls, and separate xUnit tests under `gui/avalonia/Tests/`. |
| `gui/cyberui/` | C++23 UI widget/render/ABI library with its own Makefile/CMake build, used by zero-allocation hot-path tests. |

### Supporting trees

| Path | Contents |
|---|---|
| `config/` | `providers.toml`, `mcp_tools.v3.json`, domain packs under `config/domain_packs/`, archived legacy config. |
| `capabilities/` | `registry.toml`, the capability inventory with call-path hashes, probes, receipt ids, and typed `NODATA` reasons. |
| `oracles/` | Internal positive/negative oracle fixtures and corpora (private development tree; omitted from the public mirror). |
| `packs/` | Language and domain packs. |
| `sql/migrations/` | SQLite schema migrations and migration manifest. |
| `shaders/` | Shader sources (USCWM). |
| `scripts/` | Launchers (`launch_cockpit.sh`), service unit (`cyberd.service`), and `scripts/verify/` gates/scripts. |
| `verification/` | Internal cut-wire aliases, kill-gate registers, provenance/guard receipts and TLA+ specs (private development tree; omitted from the public mirror). |
| `tests/` | Test binaries, fixtures, and runtime helpers (`harness_bin.hpp`, `scratch_root.hpp`, `rt_audit_preload.c`). |
| `fuzz/`, `benchmarks/` | Fuzz harness and roofline/evaluation benchmarks. |
| `docs/` | This file, `OPERATIONS.md`, generated `TUNABLES.md`, and append-only ADRs in `docs/adr/`. |

## Control and data flow

### 1. One writer, many readers

The control ledger is SQLite in WAL mode. `cyberd` is the single authority that
writes it through the signed `mission_clauses` / `control_commands` path;
`cyber`, `cyber-mcp`, the cockpit, and replay paths read it or submit
proposals. Direct table mutation from a view is not the design. See
[ADR-0005](adr/0005-sqlite-wal-single-writer.md).

Default durable artifacts:

- control ledger: `build/cyberd_control.db` (WAL), with a companion frontier
  database derived from the control DB path
- fleet store: `build/cyberd_fleet.db`
- telemetry ring: `build/cyberd_ring.shm`

### 2. Daemon tick and telemetry

`cyberd` runs one supervisory pulse by default, a bounded or unbounded control
loop with `--daemon`, or pipeline mode with `--pipeline-cycle`. Each tick
observes hardware/resources and harness state, evaluates the control FSM, and
emits 64-byte telemetry frames (`CyberTelemetryFrame` v1 / v2 in
`include/cyber/harness_abi.h`) into the shared-memory ring. `cyber-mcp`, the
cockpit bridge, and tests read the ring read-only; a missing ring or ledger is
reported as typed absence (`NODATA:ring-absent`,
`NODATA:control-ledger-absent`), not as empty success.

### 3. Dual-engine 7-phase pipeline

The control plane defines two engines and a seven-phase colored Petri net
(`include/cyber/control.hpp`):

- **Engine A** — macro R&D, discovery, adversarial planning, and evolution
  (phases P0–P3 and P6).
- **Engine B** — granular AST-scoped synthesis and hermetic verification
  (phases P4 and P5).

Phases: `P0_RECON`, `P1_RESEARCH`, `P2_ADV_SPEC`, `P3_PLAN`, `P4_SYNTH`,
`P5_VERIFY`, `P6_SEAL_EVOLVE`. The CPN places include boot, research, spec,
plan, ready queue, verifying queue, seal queue, repair queue, escalation,
sealed, and stopped; work orders carry stages `W0_CONTRACT` through
`W5_TELEMETRY`. A cycle that runs without an oracle/seal is explicitly
`--allow-unsealed` or `--exploratory` and can never record a seal.

### 4. Provider and model flow

Model selection is deterministic and declarative:

1. `config/providers.toml` declares providers, base URLs, model ids,
   capabilities, priorities, and `api_key_env` variable names.
2. `ModelRouter` (`src/control/`, headers in `include/cyber/model_router.hpp`
   and `include/cyber/provider_registry.hpp`) selects a candidate from enabled,
   unexpired, available providers using the routing policy. If none fits, the
   result is `NODATA:no-provider-fits:<tokens>`, never a silent fallback to a
   too-small model.
3. `provider_transport` performs the request. Keys are read from the
   environment at call time; selection and skips are receipted.
4. The default active local provider is the companion `cyber_llama`
   OpenAI-compatible server at `http://127.0.0.1:8080/v1`. The historical
   `lmstudio` entry is disabled/archived; `subq` is retired and fails closed
   with `NODATA:provider-retired:subq`.

`cyber-llama` integration has two layers: the HTTP provider entry above, and
an optional in-process `libllama.so` bridge (`include/cyber/llama_bridge.hpp`).
The Makefile/CMake build auto-detects a sibling `libllama.so` and links it when
present; absent that library, `cyber` uses runtime `dlopen`/`dlsym`, so the
tree builds without the companion. The bridge is ABI-pinned to a specific
`cyber_llama_ext.h` layout and fails typed `NODATA` when a tier or capability is
not actually available.

### 5. Evidence and capability flow

Evidence has three connected layers:

- **Capability registry and self-check.** `capabilities/registry.toml` and
  `src/core/capability.cpp` define `Declared -> Reachable -> Exercised ->
  Observed`. Probes return the strongest evidence they can prove; a `Symbol`
  probe can never promote a capability. `assert`/report logic refuses a pass
  without a 64-hex receipt, counts `NoData` separately from `Failed`, and makes
  a contradictory claim a hard failure. `cyber self-check [--json]` and the
  `--self-check` surfaces on `cyberd`/`cyber-mcp` report the same model.
  Wired entry points and call-path hashes are checked by
  `src/core/wiring_conformance.cpp` against `capabilities/registry.toml`.
- **Metrology receipts and gates.** `src/metrology/` implements certification
  v1 (persisted gate receipts, `cyber certify-v1`) and certification v2 (a
  24-gate bar, `cyber certify-v2`). Absence is always typed; a missing binary
  or artifact is `NODATA:...`, a stale artifact is not a pass, and only 24/24
  PASS with zero FAIL and zero NODATA certifies v2. See the current receipt
  reading procedure in [OPERATIONS.md](OPERATIONS.md).
- **Architecture fitness and ADRs.** `scripts/verify/architecture_fitness.sh`
  enforces structure/data/contract/runtime/trend baselines recorded in
  `docs/adr/fitness-manifest.tsv` and `docs/adr/api-baseline.txt`; `make check`
  runs it in strict mode. Architectural decisions are append-only ADRs in
  `docs/adr/`; the rules and refresh process are in
  [docs/adr/README.md](adr/README.md).

## Hardware baseline and simulation boundary

The build is portable C++23 with no global `-mavx2`/`-mfma` flags. SIMD kernels
carry per-function `target(...)` attributes beside scalar or lower-rung paths,
and dispatch happens at runtime through `detect_hardware()` / the `IsaRung`
ladder in `include/cyber/hardware.hpp` (see
[ADR-0004](adr/0004-no-global-mavx2.md)). A host without AVX2 is reported as
`NODATA:unsupported-baseline`, not silently downgraded.

The 12-D/tesseract/braid and quantum-flavoured subsystems are classical CPU
algorithms and mathematical indices, not physical spacetime or quantum
compute. Frontier mechanisms are expected to carry matched controls,
pre-registered kill lines, and retire conditions before being called promising;
their presence in the tree is not a performance claim.

## Security and rights

- Rights are default-deny: `UnknownQuarantine` material is never exported,
  packed, or trained on.
- Fortress code scans for secret shapes and guards instruction paths; secrets
  are held outside the tree (environment or mode-600 `.env`).
- Filesystem work can run under the Landlock sandbox (`src/sandbox/`), and the
  privileged hardware-QoS helper is reached through a peer-credential-checked
  socket (`src/hw/hw_daemon_client.cpp`).
- Provider keys are never written into receipts or logs; receipts name
  providers, models, and reasons, not secrets.

## Related documents

- [OPERATIONS.md](OPERATIONS.md) — operator runbook: retention, TLA+/TLC,
  sanitizers, coherent build directories, memory caps, gate receipts, daemon
  operations, quiet hours.
- [TUNABLES.md](TUNABLES.md) — generated registry of environment knobs and
  policy tunables (source of truth: `src/control/tunables.cpp`).
- [docs/adr/README.md](adr/README.md) — ADR rules, fitness families, API
  baseline, NODATA ratchet.
- [../BUILDING.md](BUILDING.md) and [../CONTRIBUTING.md](CONTRIBUTING.md) —
  build/test instructions and contribution workflow.
