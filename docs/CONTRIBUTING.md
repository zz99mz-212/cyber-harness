# Contributing

This repository is maintained as a receipt-backed engineering system. Changes
are expected to preserve its honesty invariants, build in an isolated build
directory, and carry the evidence that the change works. Start by reading
[ARCHITECTURE.md](ARCHITECTURE.md), [BUILDING.md](BUILDING.md),
[OPERATIONS.md](OPERATIONS.md), and [docs/adr/README.md](adr/README.md).

## Honesty and safety rules

1. **No claim without a receipt.** Do not report a metric, capability, or gate
   as passing unless a persisted, SHA-bound receipt proves it. Missing data is
   typed `NODATA:<reason>`; it is never a zero, a guess, or a pass.
2. **Producer is not judge.** Do not let a component grade or promote its own
   output. A new judged path needs a distinct producer/judge identity and a
   sealed receipt (see [ADR-0003](adr/0003-producer-not-judge.md)).
3. **Typed absence is part of the API.** When data or an artifact is absent,
   return `NODATA:<reason>` with a stable reason token; do not fabricate a
   default or silently continue (see [ADR-0002](adr/0002-typed-nodata.md)).
4. **No capability without a production call path.** A new capability needs a
   production entry point, a probe, a receipt, and (for cut-wires) a
   negative-control/cut test. A green unit test or symbol-table presence alone
   is not enough. Register it in the capability/wiring machinery as
   appropriate (`capabilities/registry.toml`, `src/core/capability.cpp`,
   `src/core/wiring_conformance.cpp`).
5. **One authority for state changes.** Do not add a second SQLite writer or a
   direct mutation path outside the signed command path and `cyberd`'s WAL
   writer. Views (`cyber`, `cyber-mcp`, the cockpit) read or propose.
6. **Rights default-deny.** Never export, pack, or train on
   `UnknownQuarantine` material. Keep rights classification attached through
   archives and receipts.
7. **No secrets in the tree.** Do not commit API keys, tokens, or credentials.
   Keys belong in the environment or a mode-600, gitignored `.env`. Provider
   entries in `config/providers.toml` name the environment variable
   (`api_key_env`), never the secret. Never log provider keys or include them
   in receipts.

## Development workflow

### Work in an isolated build directory

Never run `make` in the shared `build/` while others are editing. Use a
private build directory, and compile-check a single translation unit when
iterating:

```bash
# Private build lane
make BUILD_DIR=build/<lane> -j4 test-bins

# Compile-only check for one TU
g++ -std=c++23 -Wall -Wextra -Werror -fsyntax-only -Iinclude <path/to/file.cpp>

# Single test binary
./build/<lane>/test_<name>
```

Build flags live at the top of the `Makefile` and mirror in
`CMakeLists.txt`: `-std=c++23 -O3 -fno-fast-math -ffp-contract=off -Wall
-Wextra -Werror -fPIC -Iinclude`, plus the reproducible-build flags
(`-ffile-prefix-map`, `-frandom-seed`, `-Werror=date-time`,
`-Wl,--build-id=none`, `SOURCE_DATE_EPOCH=0`). Do not use `__DATE__` or
`__TIME__`, do not rely on fast-math or implicit FP contraction, and do not add
global `-mavx2`/`-mfma`; put AVX2/FMA kernels behind per-function `target(...)`
attributes and runtime dispatch (see [ADR-0004](adr/0004-no-global-mavx2.md)).

One writer per file when agents/developers work in parallel; coordinate before
editing shared files. Keep scratch data in `/tmp/opencode`, never in a source
directory. New tests should resolve scratch paths through
`tests/scratch_root.hpp` where possible.

### Run the relevant gates

```bash
# Strict architecture fitness (same gate as `make check`)
make BUILD_DIR=build/<lane> check

# Targeted tests while iterating
./build/<lane>/test_<name>

# Full census without stopping at the first failure
make BUILD_DIR=build/<lane> test-all JOBS=4

# Full sequential suite including fuzz and roofline benchmarks
make BUILD_DIR=build/<lane> test
```

`make test-all` classifies exit code `3` as typed `NODATA` and writes
`build/<lane>/test-status.json`. `make check` fails on architecture fitness
violations; `make test-all` runs fitness first.

If a change affects any of the following, update the corresponding recorded
artifacts and get the diff reviewed:

- **Tunables / environment knobs.** The registry in
  `src/control/tunables.cpp` owns `docs/TUNABLES.md`; `tests/test_tunables.cpp`
  rejects a stale file. Regenerate with:

  ```bash
  ./build/<lane>/test_tunables --list --md > docs/TUNABLES.md
  ```

- **Headers, declarations, or architecture modules.** Refresh the fitness
  baseline with `make fitness-update` and review the diff. Update the semantic
  API baseline with `scripts/verify/architecture_fitness.sh
  --update-api-baseline` only when the declaration change is intentional.
  Never refresh a baseline just to hide a violation. See
  [docs/adr/README.md](adr/README.md) for when refreshes are required and how
  the NODATA ratchet works.
- **Architectural decisions.** ADRs are append-only. Write a new ADR from
  `docs/adr/template.md`; to reverse or refine an old decision, add a new ADR
  and mark the old one `Superseded by ADR-NNNN`. Ground every claim in files,
  tests, or receipts.
- **CLI flags, commands, or runtime behavior.** Update the relevant docs
  (`README.md`, `docs/ARCHITECTURE.md`, `docs/BUILDING.md`,
  `docs/OPERATIONS.md`) and tests. Verify the flag exists in the shipped binary
  rather than documenting an intention.

### CMake parity

When adding or removing source files or tests, update both `Makefile` and
`CMakeLists.txt`. The two builds share source lists and test registrations;
the Makefile is the source of truth, and CI runs both the Make and
CMake/CTest suites. Check with:

```bash
cmake -S . -B build/cmake -DCMAKE_BUILD_TYPE=Release
cmake --build build/cmake -j"$(nproc)"
ctest --test-dir build/cmake --output-on-failure
```

### C# cockpit changes

The cockpit lives in `gui/avalonia/` (`CyberMissionControl.csproj`, .NET 10,
Avalonia 12, nullable enabled, warnings treated as errors). Keep the xUnit
suite under `gui/avalonia/Tests/` separate from the app project; build and test
with:

```bash
cd gui/avalonia
export DOTNET_ROOT="$HOME/.dotnet"
export PATH="$DOTNET_ROOT:$PATH"
dotnet build
dotnet test Tests/TestProject.csproj
```

The C++23 + C# Avalonia stack is the product control plane. Do not add
Python/Node runtime dependencies to the control plane; verification and
operations tooling may stay under `scripts/`.

## Commits and pull requests

- Keep commits focused and the tree coherent: do not mix unrelated generated
  artifacts or runtime state into source changes. `build/`, `.cyber/`, `.env`,
  `*.db`, `*.shm`, and `gui/avalonia/**/bin|obj/` are gitignored and must
  remain untracked.
- Explain what changed, why it is correct, and what evidence you observed
  (commands run, receipts produced, tests passed, or typed `NODATA` reasons if
  something could not be exercised). Do not state a result you did not run or
  cannot point to.
- If a change adds a capability, include its positive and negative evidence
  (canary/receipt and cut-wire or failure-path test).
- If a change modifies a contract, ledger schema, or API declaration, include
  the migration/ADR/baseline update that explains it.
- Do not edit the decision text of existing ADRs; append a new ADR instead.
- Do not commit secrets or provider keys in any form.

No formal contributor license agreement or sign-off process is documented in
this tree; licensing and redistribution are governed by `LICENSE` (all rights
reserved, no public license granted). Ask the repository owner before
redistributing contributions outside the terms in `LICENSE`.
