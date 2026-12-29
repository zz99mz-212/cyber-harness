# cyber-harness

A CPU-native cybernetic R&D harness: a C++23 microkernel with a persistent
daemon, an operator CLI, an MCP server, and an Avalonia cockpit.

`cyber-harness` v2.0.0 is a modular monolith for deterministic control,
repository intelligence, model routing, inference integration, and
receipt-backed verification. It ships as one shared library plus thin
front-ends; it does not hide missing measurements behind defaults.

## What is in the repository

| Component | Path | What it is |
|---|---|---|
| Microkernel library | `libcyber_harness.so` | Control plane, capability registry, storage, KG, metrology, fortress, fleet, and surface support code. Built from `src/` and `include/cyber/`. |
| Daemon | `cyberd` | Persistent supervisor: supervisory pulses, control loop, bounded runs, and the 7-phase autonomous pipeline; owns the single writer to the control ledger and telemetry ring. |
| Operator CLI | `cyber` | Commands for `self-check`, `init`, `chat`, `workspace`, `replay`, `tesseract`, `hpc-audit`, `gan-minimax`, `certify-v1`/`certify-v2`, `upgrade`, `lattice repair`, and more. |
| MCP server | `cyber-mcp` | Native C++23 JSON-RPC 2.0 server exposing the `harness_*` tool surface over stdio (default), Unix domain socket, or HTTP/TLS. |
| Cockpit | `gui/avalonia/` | C# .NET 10 / Avalonia 12 desktop view (`CyberMissionControl`) over live daemon artifacts and MCP/native interop. |
| C++ UI kit | `gui/cyberui/` | Header/static C++23 UI widget and rendering library used by zero-allocation hot-path proofs. |
| `cyber-llama` integration | `include/cyber/llama_bridge.hpp`, `config/providers.toml` | Optional integration with the companion `cyber-llama` local inference server: OpenAI-compatible provider entry plus optional build-time linkage to a sibling `libllama.so` (otherwise dlopen fallback). `cyber-llama` is an external companion project, not built by this tree. |

The product control-plane stack is **C++23 + C# Avalonia**. Verification and
operations scripts live under `scripts/`; they are not part of the runtime
control plane.

## Design laws

These invariants are enforced in code and tests, and they shape how to read
the output of this project:

1. **No claim without a receipt.** A metric is a target, typed absence, model
   output, or proof obligation until a persisted receipt exists. See
   [ADR-0003](docs/adr/0003-producer-not-judge.md).
2. **Producer is never the judge.** The plane or process that produces an
   artifact does not grade or promote it; sealed receipts carry distinct
   producer and judge identities.
3. **Typed absence, never guessed values.** Missing data is
   `NODATA:<reason>` (and unmeasured numbers are NaN with an explicit validity
   flag). `NODATA` is never a zero, a pass, or a silent default. See
   [ADR-0002](docs/adr/0002-typed-nodata.md).
4. **No capability without a production call path.** Capabilities move through
   `Declared -> Reachable -> Exercised -> Observed`; symbol-table presence is
   not evidence. `cyber self-check` reports `NODATA` and failures separately.
5. **One authority for state changes.** State changes go through the signed
   command path and the single SQLite WAL writer in `cyberd`; CLI, MCP, and the
   cockpit are views/proposers. See
   [ADR-0005](docs/adr/0005-sqlite-wal-single-writer.md) and
   [ADR-0001](docs/adr/0001-modular-monolith-eleven-planes.md).
6. **Rights default-deny.** `UnknownQuarantine` material is never exported,
   packed, or trained on.
7. **No secrets in the tree.** Provider keys are read from the environment
   (or a mode-600, gitignored `.env`), with the user's installed OpenCode auth
   store (`~/.local/share/opencode/auth.json`, overridable with
   `OPENCODE_AUTH_PATH`) imported at startup for variables that are not already
   set; `api_key_env` names the variable, never the secret itself. Local
   `cyber_llama` inference is primary; OpenCode Go (`deepseek-v4.1-flash`) is
   only a sparse, receipted fallback after the local catalog is exhausted. See
   [docs/OPERATIONS.md](docs/OPERATIONS.md) §8.

## Architecture at a glance

The tree is a modular monolith organized as authority planes L0–L10 (see
[ADR-0001](docs/adr/0001-modular-monolith-eleven-planes.md)). The source
layout mirrors the subsystems:

```
include/cyber/      Public C++23 headers and the C ABI (harness_abi.h)
src/core/           Core primitives, hardware detection/ISA dispatch,
                    capability registry/self-check, wiring conformance, resources
src/storage/        SQLite WAL engine, frontier WAL, PCSR graph, chunk store
src/control/        CPN FSM, dual supervisor, admission, control/planning,
                    autonomous pipeline, conversations, provider transport,
                    tunables, sessions, workflows
src/cognitive/      Frontier kernels, causality, e-graphs, discovery, model
                    lab, embedding bridges, dimensionality geometry
src/kg/             Knowledge graph, AST/plan ingestion, MAG, tesseract, RDF/
                    SPARQL/SHACL, transfer ledger, sheaf tools
src/uscwm/          Repository intelligence: CAS-v3, HNSW, topology, cache
                    locality, clone/drift, build and change coupling
src/adapter/        Project adapter, workspace index, agent-DB ingest, memory query
src/metrology/      Receipts, certification gates, cut-wire/contract registry,
                    benchmark judgement, anti-slop and kill-gate machinery
src/fortress/       Secret scanning, instruction guard, airlock, SBOM/CVE checks
src/fleet/          Provider registry/pool, model fingerprint/isomorphism,
                    local inference clients, universal IR
src/hw/             PMU feedback and privileged hardware-QoS helper client
src/surfaces/       Shipped entry points: cyberd, cyber, cyber-mcp, C ABI,
                    cockpit bridge, event fabric, MCP client
src/cli/            Additional CLI command modules
src/upgrade/        Staged self-upgrade, disaster-recovery drill, side chat
src/transfer/       Clean-room transfer and polyglot synthesis
src/net_search/     Web research and foundry satellite
src/reason/         Reasoning engine, relation vocabulary, discovery engines
src/sandbox/        Landlock sandbox
src/mesh/           Federated mesh primitives
src/physics_latent/ Latent physics fields
gui/avalonia/       .NET 10 / Avalonia 12 cockpit (CyberMissionControl)
gui/cyberui/        C++23 UI widget/render library
config/             Provider registry, domain packs, MCP tool catalog
capabilities/       Capability registry (registry.toml)
oracles/            Internal oracle fixtures (private development tree; omitted
                    from the public mirror)
packs/              Language and domain packs
sql/migrations/     SQLite schema migrations
shaders/            Shader sources
tests/              Test binaries, fixtures, and runtime preload helper
fuzz/               Fuzz harness
benchmarks/         Roofline and evaluation benchmarks
scripts/            Operator scripts, service unit, launchers
verification/       Internal cut-wire/gate/provenance registers and TLA+ specs
                    (private development tree; omitted from the public mirror)
docs/               Architecture, build, operations, tunables, and ADRs

The public mirror ships source, tests, build files, configuration, scripts and
public documentation. Internal planning, research, receipts, private R&D
tooling and agent guides are not part of the public tree; `.gitignore` keeps
those paths out of public commits.
```

For the component map, control/data flow, and links to the ADRs, see
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Quickstart

### Prerequisites

- Linux on x86-64 with an **AVX2**-capable CPU (runtime dispatch selects
  AVX-512, AVX2+FMA, AVX2, SSE4.2, or scalar; a non-AVX2 host reports
  `NODATA:unsupported-baseline`)
- `g++`/`gcc` 13 or newer with C++23 support, `make`
- CMake 3.25+ (optional CMake build)
- Development libraries: SQLite 3, OpenSSL, Z3, zlib, and X11 (for
  `gui/cyberui`)
- Optional for the cockpit: .NET 10 SDK with `DOTNET_ROOT`/`PATH` set

Full details, including .NET and troubleshooting, are in
[docs/BUILDING.md](docs/BUILDING.md).

### Build with Make

```bash
make -j"$(nproc)"
```

This builds `build/libcyber_harness.so`, `build/cyberd`, `build/cyber`,
`build/cyber-mcp`, and `build/librt_audit_preload.so`.

To build every test binary plus the fuzz and benchmark executables:

```bash
make -j"$(nproc)" test-bins
```

### Build with CMake

```bash
cmake -S . -B build/cmake -DCMAKE_BUILD_TYPE=Release
cmake --build build/cmake -j"$(nproc)"
```

The CMake build mirrors the Makefile source lists and test registrations. The
Makefile is the source of truth; see
[docs/BUILDING.md](docs/BUILDING.md) for parity notes and `ctest` usage.

## Running the stack

All commands below assume the repository root as the working directory and a
completed `make` build. Runtime state is written under `build/` and `.cyber/`,
not into source directories.

### Capability self-check

```bash
./build/cyber self-check
./build/cyber self-check --json
```

Self-check exits `0` when the admissibility report is OK and `2` otherwise.
Each capability reports its state (`Exercised`, `Observed`, `NoData`,
`Failed`); `NoData` and `Failed` are never counted as admissible. The shipped
`cyberd` and `cyber-mcp` binaries also implement `--self-check [--json]`.

### Daemon (`cyberd`)

```bash
# One supervisory pulse (default mode is also one pulse)
./build/cyberd --once --repo . \
  --db build/cyberd_control.db --shm build/cyberd_ring.shm

# Persistent control loop; bound it with --max-ticks for a finite run
./build/cyberd --daemon --repo . \
  --db build/cyberd_control.db --shm build/cyberd_ring.shm
./build/cyberd --daemon --max-ticks 200 --repo . \
  --db build/cyberd_control.db --shm build/cyberd_ring.shm

# One 7-phase pipeline cycle (bounded, unsealed exploratory run)
./build/cyberd --pipeline-cycle \
  --target src/core/core.cpp --symbol generate_ulid \
  --db /tmp/opencode/pipe.db --shm /tmp/opencode/pipe.shm \
  --allow-unsealed

./build/cyberd --help
./build/cyberd --self-check --json
```

Defaults are `--db build/cyberd_control.db`, `--shm
build/cyberd_ring.shm`, `--repo .`. An exit code of `42` means a restart is
requested (for example after a staged self-upgrade), not an error.

### MCP server (`cyber-mcp`)

```bash
printf '{"jsonrpc":"2.0","id":1,"method":"initialize"}\n{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"harness_status"}}\n' | ./build/cyber-mcp
```

Transport defaults to stdio. Supported options include
`--transport stdio|uds|http`, `--listen HOST:PORT`, `--uds-path FILE`,
`--auth-token TOKEN`, `--tls --tls-cert FILE --tls-key FILE [--tls-ca FILE]`,
`--repo DIR`, `--ring/--shm FILE`, `--db/--daemon-db FILE`, and
`--self-check [--json]`. See `./build/cyber-mcp --help`.

### Cockpit (Avalonia)

```bash
cd gui/avalonia
export DOTNET_ROOT="$HOME/.dotnet"
export PATH="$DOTNET_ROOT:$PATH"
dotnet build
cd ../..
./scripts/launch_cockpit.sh
```

The launcher requires an already-built `CyberMissionControl.dll` and a live
display (`DISPLAY` or `WAYLAND_DISPLAY`); otherwise it fails with a typed
`NODATA` message. Building the C++ tree first lets the .NET build copy
`build/libcyber_harness.so` next to the cockpit binary. The launcher points
the cockpit at `build/cyberd_ring.shm`, `.cyber/cockpit/kg_snapshot.json`, and
the built `cyber`/`cyber-mcp` binaries by default.

### Other useful CLI entry points

```bash
./build/cyber --help
./build/cyber init <repo_path>
./build/cyber chat status
./build/cyber workspace index --root . --db /tmp/opencode/ws.db
./build/cyber workspace stats --db /tmp/opencode/ws.db
./build/cyber provider stats --json
./build/cyber design plan --goal-id goal:example --statement "..." --target src/control/example.cpp --repo .
./build/cyber design plan --goals goals.tsv --repo . --json
./build/cyber certify-v1 --json
./build/cyber certify-v2 --json
./build/cyber lattice repair --repo .
```

The Conductor's plan-router path also synthesizes a long-form, evidence-bound
engineering design plan for every routed goal (Macro through Task): observed
file/test/plan evidence with SHA-256, typed NODATA register, architecture and
interface contracts, cut-wires, matched-control R&D protocol with kill gates,
P0–P6 phases, verification gates and requirement traceability. Plans are
persisted under `.cyber/design_plans/` and linked by digest in the
`plan_decision` ledger entry. They are `DRAFT:DESIGN-ONLY` artifacts — a plan,
never an execution or GREEN claim.

## Testing

```bash
# Build and run every test binary, stopping at the first failure;
# also runs fuzz_harness and bench_roofline
make test

# Build all test binaries and run every one without stopping, then summarize
make test-all
make test-all JOBS=4          # parallel; shared-resource tests stay serialized

# Architecture fitness ratchet in strict mode
make check

# CMake/CTest path
ctest --test-dir build/cmake --output-on-failure

# Sanitizer lanes (private build dirs build/asan and build/tsan)
make test-asan
make test-tsan
```

The Makefile registers 413 test binaries in `TEST_BINS` (plus the fuzz and
roofline benchmarks). `make test-all` classifies exit code `3` as typed
`NODATA` rather than failure, and writes `build/test-status.json`;
`ctest` maps the same exit code to `SKIP_RETURN_CODE`. The architecture
fitness gate is described in [docs/adr/README.md](docs/adr/README.md).

## Configuration and providers

`config/providers.toml` is the declarative provider registry. A provider
entry declares where and how to reach a model and names the environment
variable holding its key via `api_key_env`; keys live in the process
environment or a mode-600, gitignored `.env`, never in the registry or in
receipts. The default active local provider is `cyber_llama` (OpenAI-compatible
at `http://127.0.0.1:8080/v1`), alongside configured cloud entries. The
historical LM Studio entry is disabled/archived, and the SubQ provider is
retired and fails closed with `NODATA:provider-retired:subq`.

The companion `cyber-llama` server can also be linked in-process when a
sibling `libllama.so` is present at build time; otherwise the bridge falls
back to runtime `dlopen`. Override detection with `CYBER_LLAMA_LINK=0` or
`CYBER_LLAMA_LINK=1` and `CYBER_LLAMA_LIB_DIR=<dir>`.

All environment knobs and policy tunables are documented in
[docs/TUNABLES.md](docs/TUNABLES.md), which is generated from the tunables
registry. Operational procedures (retention, sanitizers, TLA+, certification
receipts, daemon monitoring) are in [docs/OPERATIONS.md](docs/OPERATIONS.md).

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — components, planes, and data/control flow
- [docs/BUILDING.md](docs/BUILDING.md) — prerequisites, build/test commands, artifacts, troubleshooting
- [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md) — workflow, honesty rules, code style, gates
- [docs/OPERATIONS.md](docs/OPERATIONS.md) — operator runbook and monitoring
- [docs/TUNABLES.md](docs/TUNABLES.md) — generated knob and tunable reference
- [docs/adr/README.md](docs/adr/README.md) — architecture decision records and fitness manifest
- [CAPABILITIES](capabilities/registry.toml) — capability registry (machine-readable)
- [LICENSE](LICENSE) — copyright and licensing terms

## Status and license

`cyber-harness` is an active R&D harness. Receipts and gate results are
per-run and stored as artifacts; this README intentionally quotes no
performance benchmark and no certification claim. Consult the persisted
receipts from your own run, `cyber self-check`, and
[docs/OPERATIONS.md](docs/OPERATIONS.md) for the honest state of this
checkout. The curated public tree excludes internal planning, research,
reports, and private R&D material.

The `LICENSE` file in this repository states: **Copyright (c) 2026 the
repository owner. All rights reserved. No public license is granted.** This
is a source-available, privately owned repository, not an open-source
project. Third-party material (including vendored dependencies with their own
license files) remains under its own license. Do not use, redistribute, or
publish this code except as permitted by the repository owner's terms.
