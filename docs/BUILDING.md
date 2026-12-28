# Building and testing

This page covers the native C++23 build, the CMake/CTest path, the .NET
cockpit, runtime artifacts, and common build failures. Every command and flag
below is present in `Makefile`, `CMakeLists.txt`, `scripts/`, or the shipped
source at the time of writing.

## Prerequisites

### Native build (required)

- Linux on **x86-64** with an AVX2-capable CPU. The build targets an AVX2
  baseline but does not pass global `-mavx2`/`-mfma`; SIMD kernels use
  per-function target attributes and runtime dispatch
  (`detect_hardware()`). On a host without AVX2 the harness reports
  `NODATA:unsupported-baseline` rather than silently running a scalar claim.
- `g++` and `gcc` 13 or newer with C++23 support (the CI workflow installs
  `g++-13 gcc-13` on Ubuntu 24.04).
- `make`
- CMake **3.25 or newer** (only for the CMake build)
- `pkg-config` (used by `gui/cyberui` and build probes)
- C/C++ development libraries linked by the binaries:
  - SQLite 3 (`libsqlite3-dev`)
  - OpenSSL (`libssl-dev`)
  - Z3 (`libz3-dev`)
  - zlib (`zlib1g-dev`)
  - X11 (`libx11-dev`) for `gui/cyberui`

The CI workflow installs the following on Ubuntu 24.04:

```bash
sudo apt-get install -y --no-install-recommends \
  g++-13 gcc-13 make cmake pkg-config \
  libsqlite3-dev libssl-dev libz3-dev zlib1g-dev libx11-dev
```

The Makefile comments note a SQLite **>= 3.51.3** durability pin. On a
Homebrew host the pinned library is detected under
`$HOMEBREW_PREFIX/opt/sqlite/lib` (or `brew --prefix sqlite`) and embedded as
an RPATH in production binaries. On a distro package build, whatever
`libsqlite3-dev` provides is linked; check the library version if you rely on
the pin.

### Cockpit (optional)

- .NET 10 SDK (`TargetFramework` is `net10.0`; Avalonia 12 packages are
  restored from NuGet).
- Set `DOTNET_ROOT` and add it to `PATH` when using a user-local install:

```bash
export DOTNET_ROOT="$HOME/.dotnet"
export PATH="$DOTNET_ROOT:$PATH"
```

## Compiler flags and reproducibility

The Makefile uses:

```text
-std=c++23 -O3 -fno-fast-math -ffp-contract=off -Wall -Wextra -Werror -fPIC -Iinclude
```

plus the U16 hermetic-build flags:

```text
-ffile-prefix-map=$(CURDIR)=. -frandom-seed=cyber-harness -Werror=date-time
-Wl,--build-id=none
SOURCE_DATE_EPOCH=0
```

Consequences for contributors:

- `__DATE__` and `__TIME__` are hard errors (`-Werror=date-time`).
- `-fno-fast-math` and `-ffp-contract=off` are always on; do not depend on
  fast-math or implicit FMA contraction.
- Do not add global `-mavx2`/`-mfma`; use per-function
  `__attribute__((target("avx2,fma")))` and runtime dispatch as the existing
  kernels do.
- Header dependency tracking (`-MMD -MP`) is on for all rules compiling into
  `$(BUILD_DIR)`; do not bypass it.

## Building with Make

The Makefile is the source of truth for source lists and test registration.

```bash
# Default target: library, cyberd, cyber, cyber-mcp, librt_audit_preload.so
make -j"$(nproc)"

# Build every test binary plus fuzz and benchmark executables
make -j"$(nproc)" test-bins
```

Outputs land in `build/` by default:

- `build/libcyber_harness.so`
- `build/cyberd`
- `build/cyber`
- `build/cyber-mcp`
- `build/librt_audit_preload.so` (test preload helper)
- built test binaries `build/test_*`, plus `build/fuzz_harness`,
  `build/bench_roofline`, `build/eval_v2_runner`, `build/live_local_bench`,
  `build/long_horizon_bench`

Useful make targets:

| Target | Behavior |
|---|---|
| `make` / `make all` | Build the shipped binaries and shared library. |
| `make test-bins` | Build all registered test binaries plus fuzz/benchmark binaries. |
| `make test` | Build, run every `TEST_BINS` binary in order (stops at first failure), then run `fuzz_harness` and `bench_roofline`; writes `$(BUILD_DIR)/test-status.json`. |
| `make test-all` | Build all tests, run strict fitness first, then run every `TEST_BINS` binary without stopping and write a summary plus `$(BUILD_DIR)/test-status.json`. Exit code `3` is classified as `NODATA`. |
| `make check` | Run the architecture fitness gate in strict mode (no test suite). |
| `make fitness` | Same strict fitness run, writing `$(BUILD_DIR)/architecture-fitness.json`. |
| `make fitness-selftest` | Prove the fitness gate can detect violations. |
| `make fitness-update` | Re-record the fitness baseline after a reviewed change. |
| `make fuzz` | Run `$(BUILD_DIR)/fuzz_harness`. |
| `make bench` | Run `$(BUILD_DIR)/bench_roofline`. |
| `make test-asan` | Rebuild and test with ASan+UBSan in `build/asan`. |
| `make test-tsan` | Rebuild and test with ThreadSanitizer in `build/tsan`. |
| `make test-lmstudio-tsan` | Opt-in TSan stress for LM Studio residency/dwell state. |
| `make clean` | Remove `$(BUILD_DIR)`. |

Useful make variables:

- `BUILD_DIR` — override the build directory. Always use a private directory
  when multiple agents or parallel builds share this checkout:

  ```bash
  make BUILD_DIR=build/my-lane -j4 test-bins
  ```

- `JOBS` — concurrency for `make test-all` (default `1`; `JOBS=4` is
  reasonable on a 16-core host). Shared-resource tests in
  `TEST_ALL_SERIALIZED` still run one at a time.
- `CYBER_LLAMA_LINK` — `auto` (default), `1`, or `0`/`off`/`no`/`false`.
- `CYBER_LLAMA_LIB_DIR` — directory containing `libllama.so` or
  `libllama.so.0` (default `$HOME/Documents/Github/cyber-llama/build/bin`).
- `FITNESS_REPORT` — path for the strict fitness JSON report.

### What `cyber_llama` linkage does

When `CYBER_LLAMA_LINK` is not disabled and `libllama.so` (or `.so.0`) exists
in `CYBER_LLAMA_LIB_DIR`, the Makefile links `build/cyber` against it with
`--no-as-needed` and adds an RPATH to that directory. If the sibling library
is absent, no flag is added; `cyber` remains dlopen-only and loads `libllama`
at runtime when configured. To force one behavior:

```bash
make CYBER_LLAMA_LINK=0 -j"$(nproc)" build/cyber
make CYBER_LLAMA_LINK=1 CYBER_LLAMA_LIB_DIR=/path/to/lib -j"$(nproc)" build/cyber
```

## Building with CMake

The CMake build uses the same C++23 compiler flags and mirrors the Makefile's
library source list and test registrations (`TEST_BINS` parity is a checked
invariant). `CYBER_LIB_SOURCES` comments name the Makefile as source of truth.

```bash
cmake -S . -B build/cmake -DCMAKE_BUILD_TYPE=Release
cmake --build build/cmake -j"$(nproc)"
```

Build products are placed under `build/cmake/`. Useful commands:

```bash
# Run all registered tests; ctest runs them from the source root and maps
# exit code 3 (typed NODATA) to SKIP_RETURN_CODE.
ctest --test-dir build/cmake --output-on-failure

# Equivalent aggregate target defined by CMakeLists.txt
cmake --build build/cmake --target test_all

# Opt-in TSan stress test target
cmake -S . -B build/tsan -DCYBER_TSAN_HARNESS=ON
cmake --build build/tsan
```

CMake cache options:

- `CYBER_LLAMA_LINK` — string `auto`/`1`/`0`; default `auto`.
- `CYBER_LLAMA_LIB_DIR` — default
  `$ENV{HOME}/Documents/Github/cyber-llama/build/bin`.
- `CYBER_TSAN_HARNESS` — `OFF` by default; builds `test_lmstudio_tsan`.
- `CMAKE_BUILD_TYPE` — no build type is forced by the project; the
  reproducibility flags (`-O3`, etc.) are added explicitly.

CMake notes:

- `gui/cyberui` is built through its own Makefile (`make -C gui/cyberui`) to
  produce `gui/cyberui/build/libcyberui.a` for the zero-allocation test
  targets; `make`/`gmake` must be available.
- The SQLite Homebrew RPATH is applied to `cyber_harness`, `cyberd`, `cyber`,
  and `cyber-mcp`; tests receive it through their CTest environment instead
  of an absolute RUNPATH.
- `ctest` runs each test with working directory set to the source root, so
  repo-relative fixtures resolve correctly.

## Building the cockpit

Build the C++ tree first so the .NET build can copy
`build/libcyber_harness.so` next to the cockpit binary (the
`CopyNativeHarness` target copies it when present; if absent, the UI reports
`NODATA:native-library-absent`).

```bash
make -j"$(nproc)" all

cd gui/avalonia
export DOTNET_ROOT="$HOME/.dotnet"
export PATH="$DOTNET_ROOT:$PATH"
dotnet build

# xUnit test project (separate from the app project)
dotnet test Tests/TestProject.csproj
```

The application project is `gui/avalonia/CyberMissionControl.csproj`
(`net10.0`, `TreatWarningsAsErrors=true`, `Nullable=enable`, Avalonia 12).
Build output is `gui/avalonia/bin/Debug/net10.0/CyberMissionControl.dll`.

Launch with live repo wiring:

```bash
./scripts/launch_cockpit.sh
```

The launcher does not build anything and requires a graphical session
(`DISPLAY` or `WAYLAND_DISPLAY`); otherwise it exits `2` with a typed
`NODATA:cockpit-not-built:...` or `NODATA:no-display:...` message. Relevant
environment overrides are listed at the top of `scripts/launch_cockpit.sh`
(`CYBER_RING_SHM`, `CYBER_COCKPIT_SNAPSHOT`, `CYBER_CLI_PATH`,
`CYBER_MCP_PATH`, `CYBER_CAPABILITY_JSON`, `CYBER_MAG_JSON`,
`CYBER_GUI_MCP_FALLBACK`, etc.).

## Runtime artifacts and scratch paths

Generated and runtime state is kept out of source control (see `.gitignore`):

| Path | Contents |
|---|---|
| `build/` | Native build products, object files, dependency files, test logs (`build/test-all-logs/`), `build/test-status.json`, `build/architecture-fitness.json`, `build/architecture-fitness-history.tsv`. |
| `build/cyberd_control.db` | Default SQLite WAL control ledger (created by `cyberd`; default path). |
| `build/cyberd_ring.shm` | Default shared-memory telemetry ring. |
| `build/cyberd_fleet.db` | Default durable fleet store. |
| `.cyber/` | Harness runtime state: sessions, project memory, ledgers, receipts, upgrade staging, cockpit snapshots. Regenerated by the daemon/CLI; never source. |
| `gui/avalonia/**/bin/`, `gui/avalonia/**/obj/` | .NET build outputs. |
| `/tmp/opencode/` | Approved scratch directory for tests, temporary databases, drills, and logs. Never write test artifacts into a source directory. |

New tests should use `tests/scratch_root.hpp` rather than hard-coding
`/tmp/opencode` paths where possible. For rituals that need a memory cap, use
`scripts/verify/mem_capped.sh` (cgroup-based; falls back with
`NODATA:cgroup-unavailable` if systemd-run is unavailable). See
[OPERATIONS.md](OPERATIONS.md) for details.

## Troubleshooting

| Symptom | Likely cause and fix |
|---|---|
| `error: macro "__DATE__" / "__TIME__" ...` or `-Werror=date-time` | The build forbids timestamp macros for reproducible builds. Remove the timestamp use or pass a deterministic value explicitly. |
| Undefined symbols, rc=127, or segfault (rc=139) in a test | Incoherent/stale build tree (for example mixing objects compiled with different headers/ABIs). Use a private `BUILD_DIR`, rebuild from clean, and check that the library and test binaries have the same build timestamp. `-MMD -MP` tracks headers for rules that compile into `$(BUILD_DIR)`; never compile objects manually into the shared `build/`. |
| `libsqlite3.so` version/missing error at runtime | The source expects the SQLite development/runtime library. On Homebrew, ensure the pinned SQLite exists under `$HOMEBREW_PREFIX/opt/sqlite/lib` or is discoverable via `brew --prefix sqlite`; the Makefile/CMake embed an RPATH on production binaries and tests receive the path via environment. Reconfigure/rebuild after changing it. |
| Link error resolving `libllama` symbols | A sibling `libllama.so` was detected but is incompatible or unwanted. Rebuild with `CYBER_LLAMA_LINK=0` or point `CYBER_LLAMA_LIB_DIR` at the correct library; absence of `libllama` is a supported configuration (dlopen fallback). |
| `gui/cyberui` build fails on missing X11 headers/libs | Install `libx11-dev` (and `pkg-config`). Run `make -C gui/cyberui config` to see detected `x11`, `atspi-2`, and `dbus-1` state; optional accessibility features are feature-detected and reported, but X11 is needed for the widgets' platform build. |
| CMake configure fails looking for `make`/`gmake` | CMake builds `gui/cyberui` through its Makefile; install `make` or `gmake`. |
| TSan test aborts with `FATAL: ThreadSanitizer: unexpected memory mapping` | Host ASLR entropy can defeat TSan mapping layout. Run the TSan binary/script under `setarch "$(uname -m)" -R ...` (the sanitizer runner itself does not wrap in `setarch`). See [OPERATIONS.md](OPERATIONS.md). |
| `make test` fails immediately but a binary passes when run alone | Check whether the failing binary is an expected `NODATA` (exit 3 in `test-all`/CTest) or an incoherent build. Use `make test-all` to run the full census and read `build/test-status.json` and `build/test-all-logs/`. |
| Cockpit launcher prints `NODATA:cockpit-not-built:...` | Build the cockpit first (`dotnet build gui/avalonia/CyberMissionControl.csproj`) and ensure `gui/avalonia/bin/Debug/net10.0/CyberMissionControl.dll` exists. |
| Cockpit launcher prints `NODATA:no-display:...` | Start it from a graphical session with `DISPLAY` or `WAYLAND_DISPLAY` set. |
| Cockpit shows `NODATA:native-library-absent` | Build the native library (`make`) before `dotnet build`; the .NET build copies `build/libcyber_harness.so` into its output only if it exists at build time. |
| Test process exits 137 | `137` is an OOM/memory-cap kill; at a timeout it may be classified differently by the sanitizer runner. Use a private build dir and `JOBS` control; see [OPERATIONS.md](OPERATIONS.md) memory-cap policy. |
