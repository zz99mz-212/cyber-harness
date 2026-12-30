# OPERATIONS - cyber-harness runbook

Operator runbook for the recurring operational jobs in this repository. Every
number and claim below is either a receipt in this tree, a command run while
writing this file, or a recorded measurement whose source is named. Anything
that is not proven is typed `NODATA:<reason>` - never guessed, never rounded
into a pass.

Evidence tiers used in the "verified by" lines:

| Tier | Meaning |
|---|---|
| RECEIPT | A persisted JSON/log artifact in the tree (`.cyber/...`). |
| MEASURED-NOW | A command run on 2026-12-16 while writing this file. |
| RECORD | A session/ledger/memory record (`.cyber/sessions/`, `.cyber/project_memory/`), i.e. a human/agent claim that was itself verified at the time, not a machine receipt. |
| NODATA | Not proven. The reason is always stated. |

Scratch space is `/tmp/opencode`; never write test artifacts into the source
tree.

---

## 1. Memory DB retention and local archive

### State (MEASURED-NOW)

```bash
stat -c %s .cyber/project_memory.db     # 5382213632  (5.01 GiB; du -sh = 5.1G)
```

The DB holds `records` (75,964 rows), `quarantine_records` (643,243 rows), the
`records_fts*` shadow tables, and the preserved tables `projects`,
`ingest_sources`, `ingest_watermarks` (row counts from the W4-QPOLICY brief,
measured on a byte copy). The schema does not yet have an incremental vacuum
policy; a full `VACUUM` rewrites the file.

### Backup-first procedure

`scripts/verify/compact_memory_db.sh` enforces the order itself: pre-flight
`integrity_check`+`quick_check`, then a verified online `.backup`, then (only
if the backup's integrity, row count and preserved-table counts match) archive
verification, then one `BEGIN IMMEDIATE` delete transaction, FTS rebuild and
`VACUUM`. A failure keeps the verified backup.

Always dry-run first (read-only, writes nothing, no backup):

```bash
scripts/verify/compact_memory_db.sh --db .cyber/project_memory.db \
  --retain-days 14 --archive-dir .cyber/memory_archive/run-14d --dry-run
```

Expected output shape: `[preflight] db=... size=... ts_column=ts_ms ...`,
`[policy] total=... keep_in_window=... protected_out_of_window=... delete=...`,
`[dry-run] quick_check=ok ...`, and the explicit
`[dry-run] NODATA:post-size-requires-vacuum` (a projected size is never claimed
before a real VACUUM).

Apply (only after the operator authorizes the policy):

```bash
scripts/verify/compact_memory_db.sh --db .cyber/project_memory.db \
  --retain-days 14 --archive-dir .cyber/memory_archive/run-14d \
  --backup-dir /tmp/opencode --bar-mib 512 --require-bar
```

Re-apply an existing archive later (`--archive-dir` pointing at a directory
with `manifest.tsv` verifies the manifest and deletes exactly its rows):

```bash
scripts/verify/compact_memory_db.sh --db .cyber/project_memory.db \
  --archive-dir .cyber/memory_archive/run-14d --backup-dir /tmp/opencode
```

### Measured policy options (on a byte copy, never the live DB)

| Option | Policy | Final DB | 512 MiB bar |
|---|---|---:|---|
| A | records 90 d, no archive | 5,378,211,840 B (5.01 GiB) | **NOT-MET** (MEASURED) |
| B | archive quarantine + records 90 d | 4,109,524,992 B (3.83 GiB) | **NOT-MET** (MODELED: dbstat arithmetic on A) |
| C | archive quarantine + records > 14 d | **155,418,624 B (148.2 MiB)** | **MET** (MEASURED, `PASS:memory-compaction`) |

Option C's archive is **4,250,191,981 B** (4.25 GB decimal / 3.96 GiB; 28
chunks = 4,250,181,632 B plus an 8,980 B manifest). Reconcile: `records`
49,030 live + 26,934 archived = 75,964; `quarantine_records` 0 + 643,243 =
643,243. Post conditions: `integrity_check=ok`, `quick_check=ok`, FTS
integrity ok, `fts_docsize=49,030`, 20-row sample and FTS MATCH replay OK.
Peak RSS for the full run was 77,936 KiB (76.1 MiB) with `--mem-cap-mib 0`.

**The 512 MiB bar is NOT met by records-only retention.** A 90-day records-only
run leaves 5.01 GiB; archiving quarantine but keeping 90 days is modeled at
3.83 GiB. Only the 14-day records window (option C) meets the bar.

### The archive is local-only

The archive keeps every row's quarantine classification and reason. It is
never exported, packed for training or shared; quarantined material stays
under rights default-deny (`UnknownQuarantine` never leaves the host). The
documented target is `.cyber/memory_archive/`; the measured archive currently
lives in scratch at `/tmp/opencode/w4_qpolicy/arch_proof` (with
`manifest.tsv`, `MANIFEST.sha256`, `RESTORE.sh`, `README.txt`, `chunks/`).

### Failure modes (typed)

| Exit | Meaning |
|---|---|
| 0 | PASS; bar state printed as `MET`/`NOT-MET` |
| 1 | `RED:compaction-invariant-violated:...` or `RED:size-bar-not-met` (backup preserved) |
| 2 | usage or `NODATA:db-missing`, `NODATA:disk-space`, `NODATA:pre-integrity` |
| 3 | `RED:backup-unverified:...` - nothing was deleted |
| 4 | `NODATA:memory-cap-hit` - rerun with `--mem-cap-mib 0`; backup kept |
| 5 | archive verification failed, e.g. `RED:archive-chunk-sha-mismatch` (cut-wire: refuses to delete) |

A `kill -9` during the run leaves either the original DB (the delete
transaction rolls back) or the fully committed post-delete DB; the verified
backup predates both.

**Verified by:** `scripts/verify/compact_memory_db.sh` (safety contract in its
header); `/tmp/opencode/w4_qpolicy/BRIEF.md` and
`/tmp/opencode/w4_qpolicy/evidence/{apply14b.out,cutreal.out,run90.out}` for
options A/B/C (byte copy of the DB, sha256 `c173e898...`); `stat` above for the
live size. Applying C to the live `.cyber/project_memory.db` is
`NODATA:not-run` - it awaits operator authorization.

---

## 2. TLA+ / TLC

### Prerequisites

```bash
java -version          # present: OpenJDK 21.0.13.1
find . -name 'tla2tools*.jar'   # none in the repo
```

`tla2tools.jar` is deliberately not vendored. It was fetched to scratch at
`/tmp/opencode/w5_tla/tla2tools.jar` with

```bash
sha256sum /tmp/opencode/w5_tla/tla2tools.jar
# b6cd3c359d6b9f5ee8af6699fb8e0e87606cbbff644954fbe79fd8f4b68da6f7
```

### Command

```bash
TLA2TOOLS_JAR=/tmp/opencode/w5_tla/tla2tools.jar scripts/verify/run_tla_tlc.sh
```

Expected shape: `tla2tools: <jar>`, `java: ...`, one
`== <Spec>: TLC rc=<n> verdict=<PASS|...> ==` per spec
(`CyberdWalAndRing`, `WorktreeAstCrdt`, `ShadowCanaryHandoff`), a
`NONVACUITY` line (`REFUTED` means the deliberately false invariant was caught),
then `SUMMARY: clean=3 observed-violation=0 failed=0 nonvacuity=REFUTED` and
`RESULT: PASS`. TLC always runs through `mem_capped.sh` (8 GiB cgroup) with a
JVM heap cap (default 1500 MiB) and a 120 s per-run timeout.

### Receipt

`.cyber/certify-v2/G21.json`, schema `cyber.tla_tlc_receipt.v1`, verdict
`PASS`: three specs PASS, `tla2tools_sha256` matching the jar above,
states generated/distinct 255/150, 613/324, 27/15, non-vacuity `REFUTED` on all
three, and a `digest` over the specs and jar sha.

### Failure modes

| Exit | Meaning |
|---|---|
| 0 | all specs clean and the non-vacuity control was refuted |
| 2 | `NODATA:tlc-unavailable (java=..., tla2tools=...)` - never a pass |
| 3 | `CHECKED-WITH-OBSERVED-VIOLATION` - `NeverSwapWhenFrozen` is a known observed violation of the shipped `ShadowCanaryHandoff` model, reported with its trace |
| 1 | TLC error/timeout, missing spec, unexpected invariant, or a vacuous control |

**Verified by:** `.cyber/certify-v2/G21.json` (RECEIPT); `java -version` and
the jar sha256 (MEASURED-NOW); `scripts/verify/run_tla_tlc.sh` exit-code table.

---

## 3. Sanitizers (ASan/UBSan and TSan)

### Runner

```bash
scripts/verify/run_sanitizer_sweep.sh --self-test          # proves the classifier
scripts/verify/run_sanitizer_sweep.sh --only test_core,test_engineering_pool
setarch "$(uname -m)" -R scripts/verify/run_sanitizer_sweep.sh --tsan --timeout 180
```

Builds go into a private `build/san_<tag>` (never the shared `build/`) under
`mem_capped.sh` at `-j<=4`. Per-binary JSON summaries default to
`/tmp/opencode/p30sansweep_<tag>/summary.json`.

### The two hard rules

1. **ASan runs are UNCAPPED.** `ulimit -v` conflicts with ASan's shadow
   mapping, so ASan is run with
   `ASAN_OPTIONS=hard_rss_limit_mb=4096:detect_leaks=1:halt_on_error=1`
   (plus `UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1`) and the real peak
   RSS is recorded from `/usr/bin/time -v`. The cap applies to the build only.
2. **TSan needs `setarch -R` on this host.** MEASURED-NOW with a two-thread
   probe: without `setarch` it aborts at startup with
   `FATAL: ThreadSanitizer: unexpected memory mapping ...` (rc=66); under
   `setarch $(uname -m) -R` it exits 0. The host has
   `kernel.randomize_va_space=2` (high ASLR entropy). The runner itself does
   not wrap runs in `setarch`, so launch the whole script under it.

### Classifying results

| rc / condition | Status |
|---|---|
| 0 | `PASS` |
| 124, or 137 **at/after** the timeout | `TIMED_OUT` - a timeout, not a memory cap |
| 137 **before** the timeout (OOM kill), or a sanitizer/hard-rss OOM log | `MEMORY_CAP` = `NODATA:memory-cap` (exit 4) - never a pass |
| any other non-zero | `FAIL`, with the sanitizer excerpt |

### Current state

`.cyber/certify-v1/G02.json` is
`NODATA:artifact-missing:.cyber/certify-v1/artifacts/G02/asan.json`. The last
recorded aggregates were ASan 148 pass / 7 fail / 9 timeout and TSan 150 pass /
6 fail / 7 timeout / 1 libz3 report, and were not re-run in the later audit.
Sanitizers are therefore **not green**.

**Verified by:** `scripts/verify/run_sanitizer_sweep.sh` (header semantics and
`classify()`); the TSan probe run above (MEASURED-NOW); `G02.json` (RECEIPT);
`.cyber/sessions/plan30-remaining-ledger.md:42` (RECORD).

---

## 4. Coherent build directories

### Rule

Only a **private** `BUILD_DIR` is trustworthy:

```bash
scripts/verify/mem_capped.sh make BUILD_DIR=build/<lane> -j4 <targets>
# or, for a compile-only check of one TU:
g++ -std=c++23 -fsyntax-only -I include <file.cpp>
```

Never `make` in the shared `build/` while anyone else is editing.

### Why (MEASURED-NOW + RECORD)

```bash
stat -c '%y %n' build/libcyber_harness.so build/test_core
# 2026-12-16 09:11:33 build/libcyber_harness.so
# 2026-12-15 20:26:39 build/test_core        <- older than the library
```

A shared build mixes binaries from different dates. Recorded fallout: 157 of
159 `build/test_*` binaries older than `libcyber_harness.so`;
`test_worktree_sandbox` rc=127 (`undefined reference to merge_and_commit`), and
`test_tournament` / `test_session_dag` rc=139 segfaults. Root cause of the
segfault class: a stale `json_lite.o` compiled against older headers produced
an ODR/ABI mismatch with freshly built tests (the "JSON Value ABI skew"), and a
seeded build mixed ABIs. Rebuilding that TU from the current tree in a private
build fixed it.

### Child-binary resolution

A test must resolve child binaries from its **own** directory (e.g.
`dirname(argv[0])` or `/proc/self/exe`), with **no `./build/...` fallback** - a
fallback silently tests a different binary than the one that was built. This is
the rule, not yet a fully audited state: fallbacks still exist, e.g.
`tests/test_capability.cpp:370` (`"./build/cyber-mcp"`) and
`tests/test_cli_memory_rdf.cpp:158` (`"./build/cyber"`). A full audit is
`NODATA:not-run`.

### Failure signatures

| rc | Meaning |
|---|---|
| 127 | missing symbol/executable: incoherent build (or a genuinely absent binary) |
| 139 | segfault: ABI skew / stale object, not automatically a product bug |
| 137 | memory cap or timeout (see §5) |

**Verified by:** the `stat` mtimes (MEASURED-NOW); the fallback grep
(MEASURED-NOW); `.cyber/project_memory/home_mike_Documents_Github_cyber-harness.md`
records at lines 81431, 99964, 100036, 100125, 100390 (RECORD).

---

## 5. Memory cap policy

`ulimit -v 6291456` (6 GiB virtual address space) is a **test-run safety net**,
not a product design. It appears in:
`scripts/verify/run_live_soak_and_3repos.sh:68`,
`scripts/verify/run_cmbei_panel.sh:476`, and
`scripts/verify/e2e_v1_boundary_gate.sh` (`E2E_MEM_LIMIT_KB`, default 6291456).

The product envelope is different and is not a hard 6 GiB: the daemon steady
bar is `<= 250 MiB`, and the machine window is
`U = min(cgroup memory.max, MemTotal - 512 MiB)` with a 2 GiB floor and 4 GiB
tuning target, **no hard cap** (master §6, Plan 22 §2).

For long work prefer the cgroup mechanism over `ulimit -v`:

```bash
CYBER_MEM_CAP_MIB=8192 scripts/verify/mem_capped.sh make -j4 <targets>
```

`mem_capped.sh` runs the command in a user scope with `MemoryMax=<cap>M` and
`MemorySwapMax=0`; if `systemd-run` is unavailable it prints
`NODATA:cgroup-unavailable` and falls back to `MAKEFLAGS=-j2`.

**`rc=137` means `NODATA:memory-cap-hit` (the scope was OOM-killed), never a
pass.** If the 137 happened at the wall-clock timeout, it is a TIMEOUT instead
(see §3); `rc=124` is always a timeout.

**Verified by:** the three scripts above and
`plans/MASTER-ARCHITECTURE-AND-PRODUCTION-LOOP.md:372` /
`plans/plans/22-HARDWARE-ENVELOPE-DYNAMIC-DISPATCH-AND-RESOURCE-GOVERNANCE.md`
(contract text); `scripts/verify/mem_capped.sh`.

---

## 6. Gates: reading certify-v1 / certify-v2

### certify-v1 (14 persisted gate receipts)

```bash
./build/cyber certify-v1 [--root .cyber/certify-v1] [--json] \
  [--receipt <path>] [--require-fresh-sha]
```

Each `.cyber/certify-v1/G01.json .. G14.json` has schema
`certify_v1_gate.v1` with `gate`, `title`, `status`, `measured`, `evidence`
(path + sha256) and `payload_sha256`. `status` is `PASS`, `FAIL...`, or
`NODATA:<reason>`. Aggregate exit codes: **0 CERTIFIED, 2 NOT-CERTIFIED
(>= 1 FAIL), 3 NOT-CERTIFIED (NODATA only), 1 usage/IO error**.

### certify-v2 (the live 24-gate bar)

`.cyber/certify-v2/receipt.json`, schema `certify_v2_receipt.v1`,
`producer_plane: L5_JUDGE`. Gate status wire forms are exactly
`PASS`, `FAIL:exit-<rc>`, `FAIL:signal`, `NODATA:<reason>`. Honesty rules:
a missing binary is `NODATA:missing-binary`, a 127 is NODATA (not FAIL), a
PASS whose declared artifact predates HEAD becomes `NODATA:stale-artifact`,
and a declared artifact that does not appear is `NODATA:artifact-missing`.
**Only 24/24 PASS with 0 FAIL and 0 NODATA certifies.**

### What a typed NODATA means

`NODATA:<reason>` is an absence of measurement: it is never a pass, never a
zero, never a guess. Read the reason after the colon (`artifact-missing`,
`tlc-unavailable`, `memory-cap`, `cmbei-unmeasured:fields-incomplete`, ...).
A NODATA gate blocks certification exactly like a FAIL for the "is it done"
question, but it must not be reported as a failure of the thing tested.

### Current honest state (RECEIPT)

`.cyber/certify-v2/receipt.json`: `blocks_passed=6`, `blocks_total=24`,
`failed=16`, `nodata=2`, `all_gates_passed=false`, `certified_v2=false`.
**NOT-CERTIFIED is the honest current state.** Examples:
`G02` = `NODATA:artifact-missing:...asan.json`,
`G14` = `NODATA:flag-missing:--require-fresh-sha`,
`G22` = `FAIL:exit-139`, `G23` = `FAIL:exit-139`.
Caution: a receipt row can be stale relative to its artifact - the current
`G17.json` records `FAIL:cmbei-below-bar`, while the receipt row still says
`NODATA:cmbei-unmeasured:fields-incomplete`. Re-read the artifact and its
`generated_at` before quoting a gate.

**Verified by:** `include/cyber/certify_v1.hpp`,
`include/cyber/certify_v2.hpp`; `.cyber/certify-v2/receipt.json`,
`.cyber/certify-v1/G02.json`, `G14.json`, `.cyber/certify-v2/G17.json`
(RECEIPT).

---

## 7. Daemon operations (cyberd)

### Launch

```bash
# one supervisory pulse, bounded and observable
scripts/verify/mem_capped.sh ./build/cyberd --once --repo . \
  --db build/cyberd_control.db --shm build/cyberd_ring.shm

# persistent control loop (systemd unit uses --daemon)
./build/cyberd --daemon --repo . --db build/cyberd_control.db \
  --shm build/cyberd_ring.shm
./build/cyberd --daemon --max-ticks 200 ...     # bounded run

# one 7-phase pipeline cycle
./build/cyberd --pipeline-cycle --target src/core/core.cpp --symbol generate_ulid \
  --db /tmp/opencode/pipe.db --shm /tmp/opencode/pipe.shm --allow-unsealed
```

Other modes from `cyberd --help`: `--dev-mode`, `--meta-once`, `--meta-daemon`,
`--offline-synth`, `--record-tape/--replay-tape`.

### Monitor

| What | Where / command |
|---|---|
| process | `pgrep -af cyberd`; session-local pid file `/tmp/opencode/cyberd_relaunch.pid` |
| telemetry ring | `build/cyberd_ring.shm` (SPMC ring) |
| control ledger | `build/cyberd_control.db` (SQLite WAL) |
| durable fleet store | `build/cyberd_fleet.db` |
| capability dashboard | `./build/cyber self-check [--json]` |
| logs | the launching shell / `nohup` log; `journalctl` when installed as a unit |

`cyber self-check --json` reports `ok`, `total`, `admissible`, `failures[]` and
`capabilities[]`, each capability with `state` (`Exercised`, `Observed`,
`NoData`, `Failed`), `probe_kind`, and a `receipt` that may itself be typed
`NODATA:runtime-evidence`. Admissible is exactly Exercised + Observed; NoData
and Failed are excluded.

### `rc=42` means restart

`HARNESS_RESTART_RC = 42` (`include/cyber/upgrade.hpp:25`). A daemon that
returns 42 has a pending restart (self-upgrade / shadow canary committed);
it is not an error. `scripts/cyberd.service` encodes
`Restart=on-failure`, `RestartForceExitStatus=42`, `RestartSec=2`,
`MemoryMax=256M`, `KillMode=mixed`.

### Failure modes

| rc / state | Meaning |
|---|---|
| 0 | clean exit (bounded run finished) |
| 42 | restart requested (supervisor should relaunch) |
| 137 | `NODATA:memory-cap-hit` if OOM-killed; TIMEOUT if at the time limit |
| 139 | segfault - check for an incoherent build first (§4) |
| ring absent | `NODATA:ring-absent` (attached=false) |
| control DB absent | `NODATA:control-ledger-absent` |

**Verified by:** `src/surfaces/cyberd.cpp` usage text;
`include/cyber/upgrade.hpp:25`; `scripts/cyberd.service`;
`AGENTS.md` §4 monitoring table; `.cyber/certify-v1/G03.json` for the
self-check JSON shape (RECEIPT).

### Quiet hours and the development toggle (on/off switch)

Local RX 6600 inference is refused fail-closed inside **21:00–09:00 local**
with `NODATA:local-model-forbidden-quiet-hours`. The default stays fail-closed.

To work on the model through the night without changing that default, use the
explicit development toggle (state file
`${CYBER_LLAMA_DEV_MODE_FILE:-$HOME/.config/cyber-llama/dev_mode}`, mode 600):

```bash
# canonical switch (from either repo; harness wraps the sibling script)
./scripts/cyber_llama_dev_mode.sh on "model-dev overnight"
./scripts/cyber_llama_dev_mode.sh status   # exit 0 if ON, 1 if OFF
./scripts/cyber_llama_dev_mode.sh off
./scripts/cyber_llama_dev_mode.sh toggle
```

- When ON, `cyber_llama_check_sleep_window()` returns `0` with reason
  **`OK:dev-mode`** (distinct from `OK:sleep-window-override`), the Vulkan
  scheduler admits quiet-hour ticks, `hybrid_model_router` admits local routes,
  and both server/benchmark launchers bypass their quiet-hour refusal.
- Per-process override: `CYBER_LLAMA_DEV_MODE=1` (on) or `=0` (force off even
  if the state file is ON). One-run launch flags: `--dev-mode` on
  `scripts/launch_cyber_llama_server.sh` and
  `scripts/bench/run_cyber_llama_5model_bench.sh`.
- `--force-hour` / `CYBER_LLAMA_ALLOW_SLEEP_WINDOW=1` remain as the legacy
  one-shot override with reason `OK:sleep-window-override`.
- Turn the switch **off** when finished; receipts/status strings record which
  mode admitted a run (`OK:dev-mode` vs `OK:sleep-window-override`).
- Tests isolate themselves by pointing `CYBER_LLAMA_DEV_MODE_FILE` at an absent
  path, so a developer's ON toggle never corrupts the fail-closed tests.

---

## 8. Provider credentials and local-first inference

### Installed OpenCode credentials

The harness imports provider credentials from the installed OpenCode auth
store at process startup (`cyberd` and `cyber` call
`cyber::auth::import_opencode_auth()` before provider setup):

1. **Environment wins.** If the documented variable is already set
   (`OPENCODE_GO_API_KEY`, `OPENCODE_ZEN_API_KEY`, `OPENCODE_API_KEY`, ...),
   that value is used and the store never overwrites it.
2. Otherwise the store path is resolved as:
   - `$OPENCODE_AUTH_PATH` when non-empty,
   - else `$XDG_DATA_HOME/opencode/auth.json`,
   - else `~/.local/share/opencode/auth.json`.
3. Each store entry is `{"<provider-id>": {"type": "api", "key": "..."}}`.
   The documented mapping exports the key into the provider variable:
   - `opencode-go` -> `OPENCODE_GO_API_KEY`
   - `opencode` -> `OPENCODE_API_KEY` and `OPENCODE_ZEN_API_KEY`

Only provider names and counts are logged (`provider_auth source=... imported=
... already_set=... skipped=... providers=opencode,opencode-go`); key values
are never returned, printed, logged, or written into receipts. A
missing/malformed store is a typed `NODATA:auth-store-*` reason, never an empty
success and never a crash. `config/providers.toml` has no secrets:
`api_key_env` names the variable.

### Local inference is primary

- `default_provider = "cyber_llama"` on loopback
  (`http://127.0.0.1:8080/v1`), with the locality policy preferring local
  models and the dynamic `ModelPortfolio` ranking the local catalog per task.
- Campaign launchers do **not** strip OpenCode credentials (so the installed
  auth store is available when cloud escalation is actually needed), but they
  set `CYBER_CLOUD_ESCALATION_ONLY=1`: when a local model fits, routine local
  dispatches never fail over to cloud after a local validation/rejection or
  transient error; cloud remains only for explicit escalation or when no local
  model fits the context.
- The local escalation ladder is exhausted first:
  `NVIDIA-Nemotron-3-Nano-4B-Q8_0` -> `Qwen3.5-9B-Q4_K_M` (slow
  partial-offload/looped rungs are skipped for >32k-context work).

### OpenCode Go is a sparse, receipted fallback

After the local catalog ladder has no eligible strictly-better rung, the meta
orchestrator may queue the work for **OpenCode Go** (`opencode-go`,
`deepseek-v4.1-flash`) — only when an OpenCode Go credential was imported or
set. This is deliberately sparse:

- disabled automatically when `OPENCODE_GO_API_KEY` is absent
  (`cloud_credentials=NODATA:opencode-go-key-unavailable` in the startup line),
- at most **1 active** cloud-escalated work item at a time
  (`cloud_max_active = 1`),
- at most **2 cloud escalations total** per daemon run (`cloud_max_total = 2`),
- only after repeated local failure/attempt exhaustion and an exhausted local
  catalog; a work item that has already been escalated to cloud is not
  re-queued to cloud again,
- recorded in `model_escalations.tsv` with a `cloud-fallback:`-tagged reason
  and in the meta ledger as `queued-cloud:work=...:provider=opencode-go:
  model=deepseek-v4.1-flash:from=<local>:reason=<original>`.

The startup log prints the policy without secrets:

```text
model_escalation enabled=1 ... cloud=opencode-go/deepseek-v4.1-flash
  cloud_credentials=available cloud_max_active=1 cloud_max_total=2 ...
```

Cut-wire: removing the credential leaves `cloud_credentials=NODATA:...` and
cloud escalation is refused; clearing the local catalog/portfolio leaves cloud
unreachable without the explicit escalation policy. Unsetting
`CYBER_CLOUD_ESCALATION_ONLY` reverts to the registry's general failover
behavior for non-campaign use.

## 9. Parallel campaign orchestration and multi-file work

The campaign meta-daemons are designed to run as a persistent, parallel R&D
engine rather than a single serial pipeline. The live campaign launchers wire
all of its durable context and orchestration surfaces:

```text
--workspace-db <repo workspace index>       # code symbols/MAG retrieval
--session-bus-db <session_bus.db>           # cross-session findings
--universal-memory-db <universal_memory.db> # recalled solved units
--conductor-dag --conductor-state-db <conductor.db>
--conductor-max-parallel 4 --engineering-workers 4
--workspace-max-symbols 12000 --mag-flow-max-files 2500
--research-max-ideation 12000               # explicit bounded ideation per run
--meta-brief <mission_frontier.md>          # north-star direction + constraints
--meta-corpus <prompt_memory>               # ideation corpus
--meta-goals <goals_*.tsv>                  # seeded goal contracts
```

- **Ideation:** `meta_ideation` harvests MAG gaps, plan-register gaps, prompt
  corpus, corpus mechanisms, failure families and architecture rows into
  bounded invention seeds; the planner applies them only through receipts.
- **Deep research/design:** the startup research phase runs the real research
  DAG and evidence discovery; every active goal gets an evidence-bound
  long-form design plan under `.cyber/design_plans/` (file facts, symbols,
  plan references, typed NODATA), and architecture planning expands work
  through plans rather than ad-hoc edits.
- **Parallel sessions:** `--conductor-dag` executes the release plan as a
  `SessionDag` with durable session IDs and `max_parallel` independent
  pipeline/act/audit/retool/planning nodes; the engineering pool runs up to
  `engineering_workers` tasks concurrently. Shared world-state mutations are
  serialized under the state lock, while pipeline/act work runs outside it.
- **Durable context/memory:** session-bus and universal-memory stores are
  created on first use when their paths are supplied; planning context reads
  all four sources (project memory, session bus, universal memory, workspace
  index) and `W7` sync publishes cycle outcomes back so later cycles can reuse
  them. An absent/unreadable source remains typed `NODATA:<reason>`.
- **Multi-file goals:** a goal row whose `target_file` column contains
  semicolon/comma-separated paths (`src/a.cpp;src/b.cpp`) is fanned out at
  goal-store import into one goal and one WorkItem per component
  (`<goal-id>`, `<goal-id>::f2`, ...), each carrying the shared statement and
  the sibling component marker. The Conductor can schedule the sibling
  components as parallel DAG nodes in one release wave, and each component
  keeps its own P0-P6 receipts and sealing boundary.
- **Research bounds:** `max_ideation_candidates` defaults to unbounded
  (`0`, the Plan 30 cut-wire against static caps); campaign launchers set an
  explicit bound for wall-clock safety. `R7` summarizes critique rejections by
  reason count so a large ideation candidate set cannot overflow the DAG
  node output and starve `R8`/`R9`; all candidates remain on disk. Plan
  signatures are tokenized once per ideation call (an inverted token index
  replaces per-candidate re-tokenization), and decomposition scans seeds
  through per-scale buckets, so a 19k-seed research MAG stays bounded.
- **Proposer context:** the R6 ideation proposer budgets its prompt by the
  daemon's resolved context budget (`context_budget.usable_tokens`), not the
  4M-token SubQ default; a multi-MB prompt is refused by every local model
  with `NODATA:preferred-provider-unavailable` / `budget-too-small-for-pinned`.
- **Conductor waves:** `--conductor-wave-nodes N` (default =
  `--conductor-max-parallel`) bounds how many conductor plan nodes run per
  `run_once` wave (0 restores legacy all-nodes-in-one-DAG behavior), so the
  meta-loop re-plans between waves instead of blocking until every plan item
  completes.
- **Conductor escalation:** a failed conductor pipeline node queues its work
  item onto the next strictly-better local catalog rung (and sparse
  OpenCode Go only after local exhaustion) before the DAG retry, so escalated
  work runs with its `model_override`; non-model failures (`no-oracle`,
  missing target, baseline not green, rights denial) never consume a rung.
- **Mutation evidence:** the `[PRIOR_SEAL_REJECTION]` prompt block carries the
  bounded before/after line text of surviving mutants, so seal repair can
  narrow to behavior the existing oracle distinguishes instead of guessing
  from line numbers alone.
- **Exploration portfolio:** conductor waves now skip blocked items, select
  only ready dependencies, guarantee at least one easy/high-probability target
  when available, diversify across modules/plans, and score with the durable
  UCB bandit ledger (`--bandit-exploration F`; campaign launchers use 0.75,
  0 keeps the greedy cut-wire).
- **Self-generating goals:** on a bounded cadence (`cycles_used % 4 == 0`) the
  conductor runs seeded invention through `invent`/`unify`/delta application
  and mines MAG gaps into new goals even when other goals exist, respecting
  duplicate/target-validation rules and recording `campaign_ideation` /
  `mag_goal_mining` ledger lines.
- **Grounded plan targets:** `--research-validate-plan-targets` makes R9
  reject missing/synthetic/out-of-root targets (stripping `repo_<id>:` MAG
  prefixes first) with typed NODATA instead of proposing dead paths. The
  conductor's target validation root (`set_target_validation_root`) also
  excludes missing-target plan items and retires invalid goals with
  `NODATA:target-file-missing:<file>`.
- **Experiment journal:** every conductor pipeline attempt appends a bounded
  `"experiment"` ledger line with goal/work/target ids, sealed flag, failure
  class and a bounded single-line reason for cross-cycle memory and scoring.
- **Best-of-N synthesis/repair:** `--synthesis-candidates N` and
  `--repair-candidates N` (1..3, default 1; campaign launchers use 2) issue
  deterministic alternative-approach prompts; the pipeline evaluates each
  candidate under the same compile/test/mutation/TTC gates instead of taking
  the first completion.
- **Live relinks:** `producer_sha256` hashes `/proc/self/exe`, so relinking
  `build/cyberd` while a daemon is running does not poison later pipeline
  cycles with `NODATA:producer-sha-unavailable`.
- **Verification:** a live campaign log shows `session_bus ... status=ready`,
  `universal_memory ... status=ready`, `planning_context ... session_bus=...
  universal_memory=... workspace=...`, `conductor_dag enabled=1 ...
  max_parallel=4`, and `meta_goals loaded` counts including the multi-file
  children; every claimed capability still requires its receipt.

