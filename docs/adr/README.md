# Architecture Decision Records (ADRs)

An ADR is an append-only record of one architecturally significant decision:
the context that forced it, the options considered, the decision, its
consequences (including how to back it out) and how confident we are.

This directory is a **living artifact**. Architecture here is not a diagram
that drifts from the code; it is the set of decisions the code is allowed to
embody, each with a receipt.

## Rules

1. **Append-only.** An ADR is never edited to change its decision. Fixing a
   typo is fine; changing the decision is not.
2. **A reversal is a NEW ADR.** To reverse or refine a decision, write a new
   ADR and set the old one's status to `Superseded by ADR-NNNN`. The history of
   what we believed, and why we changed our mind, is the point.
3. **Status is one of** `Proposed`, `Accepted`, `Superseded by ADR-NNNN`,
   `Deprecated`, `Rejected`.
4. **Ground every claim.** An ADR references the files, tests or receipts that
   make it true. An assertion without a reference is a wish, not a decision.
5. **Record confidence.** `high` = exercised and observed in a shipped binary;
   `medium` = implemented but not fully exercised; `low` = direction chosen
   under uncertainty, revisit on evidence.
6. **File naming.** `NNNN-kebab-title.md`, zero-padded, monotonically
   increasing. The template is `template.md` and is not an ADR.

## Relationship to fitness functions

`scripts/verify/architecture_fitness.sh` is the executable half of this
directory. It checks the five fitness families (structure, data, contract,
runtime, trend) and uses `docs/adr/fitness-manifest.tsv` as the recorded
ratchet baselines. Its ADR heuristic refuses a new architecturally significant
module that no ADR mentions. When a fitness check must be raised, the change is
reviewed together with an ADR that explains it.

### Semantic API baseline

The contract family has two layers. The first is the symbol-count proxy per
header (`symbol` lines in the manifest, `+8` growth threshold, ADR-reference
escape): it catches surface growth but not a rename or a changed signature that
keeps the count identical. The second compares declaration fingerprints against
`docs/adr/api-baseline.txt`:

```
header <TAB> kind <TAB> qualified-name <TAB> normalized-signature
```

`kind` is `func`, `type`, `const` or `var`; the signature keeps return type,
parameter types (names and defaults dropped), `const`/`&`/`&&`/`noexcept`/
`override` qualifiers and trailing return types. A declaration is a
`REMOVED`/`CHANGED` break when the baseline has a fingerprint the tree no
longer has, and an `ADDED` report when the tree has a new one. Overloads share
a key, so each key is compared as a set of signatures.

- A `REMOVED`/`CHANGED` entry **fails** `--strict` unless the header records a
  reason: an `API-BREAK: <reason>` marker in the header, or an ADR that
  references the header path.
- A pure addition **passes** but is reported; record it deliberately with
  `scripts/verify/architecture_fitness.sh --update-api-baseline` and review the
  diff.
- The scanner is a lightweight declaration scanner (no ctags/compiler). It is
  conservative: templates, attributes and macros are normalized away and
  anything it cannot parse is dropped, never invented. `--selftest` proves the
  gate: a removed function and a changed signature fail, an addition passes and
  is reported, a marked break is allowed, and the update flow restores green.

The suite is wired into the build flow:

- `make fitness` runs it in `--strict` mode and writes the JSON report to
  `$(BUILD_DIR)/architecture-fitness.json`.
- `make check` is the same strict run without the test suite.
- `make test-all` runs `fitness` before the test binaries; `make test` is
  unchanged.
- `make fitness-selftest` proves the gate can fail: it injects a violation in a
  throwaway tree and checks that `--strict` goes red, then that
  `--update-manifest` restores green. It also writes a synthetic history and
  checks that a stable window passes, an injected drift fails, a per-header
  drift names the header, and a missing history is typed NODATA.
- `make fitness-update` re-records the baseline from the current tree.

## When the manifest must be refreshed

Refresh `docs/adr/fitness-manifest.tsv` (with `make fitness-update`, then
review the diff) whenever a lane changes something the ratchet measures:

1. a header is added, removed or renamed under `include/cyber/` (the
   per-header symbol baseline and the header-only allowlist),
2. a new `NODATA:<reason>` token or a materially larger count appears in
   `src/` or `include/` (the HEAD-relative ratchet is re-recorded with
   `--update-head-baseline` after review),
3. a file legitimately gains a fixed `/tmp/opencode` scratch path (prefer
   `tests/scratch_root.hpp` instead),
4. `TEST_BINS` in the `Makefile` and the `CMakeLists.txt` registrations
   diverge (a Makefile-only test is a reviewed exception),
5. a significant module (>=10 `.cpp` files) is added without naming it in an
   ADR.

Refresh is a reviewed change, not a silent unblock: raise a number only with a
reason (normally an ADR), and never refresh just to hide a violation. A stale
manifest makes `--strict` fail on another lane's tree, which is the intended
ratchet, not a bug.

`docs/adr/api-baseline.txt` is refreshed separately, only with
`--update-api-baseline`, because it records semantic API, not surface size: a
header edit that removes or changes a declaration must either be re-recorded
there or carry an `API-BREAK:` marker / ADR reference.

## HEAD-relative NODATA ratchet

The NODATA vocabulary ratchet is measured against the committed HEAD, not an
absolute number. The manifest records:

```
nodata_baseline 2151 4354                      # legacy, kept (see below)
nodata_head <head-sha> <distinct> <total>       # live baseline
```

`nodata_head` is the count of `NODATA:<reason>` tokens in `src/` and `include/`
as committed at `<head-sha>` (read with `git grep HEAD`, so uncommitted edits
cannot move it). The working tree may not grow past that snapshot by more than
`nodata_growth_threshold`: growth is summed per token over positive deltas, so
a removal elsewhere cannot hide a new occurrence, and the failure names every
token that grew, e.g.
`NODATA grew vs HEAD 3b14147: +9 total over 1 token(s) (threshold +8): NODATA:foo(+9)`.

- A cache for a different HEAD is stale and is recomputed from the committed
  tree; it is reported as `NODATA:stale-head-baseline`, never silently trusted.
- `scripts/verify/architecture_fitness.sh --update-head-baseline` records the
  current HEAD's counts; review the `nodata_head` diff like any ratchet raise.
- The old absolute `nodata_baseline 2151 4354` is a documented legacy line. It
  aged without a per-token record and is permanently exceeded, so it cannot
  attribute its residual; it remains for the schema-2 trend history and for
  roots without git. Do not raise it to absorb unexplained occurrences.

## Trend history

The manifest holds only the current baseline, so on its own it cannot show the
direction or rate of a slow drift. Every run therefore appends one record to
`build/architecture-fitness-history.tsv` (untracked; override with
`FITNESS_HISTORY`). `make fitness` and `make fitness-update` pass
`$(BUILD_DIR)/architecture-fitness-history.tsv`, so the history lives next to
`architecture-fitness.json` for the build directory in use.

The file is tab-separated, append-only, in run order:

```
# fitness-history schema 2
# fields: generated_at head manifest_digest symbol_total symbol_baseline \
#   nodata_distinct nodata_total nodata_base_distinct nodata_base_total \
#   make_tests cmake_tests adr_count symbol_digest header_surface
2026-12-20T10:05:00Z  3b14147  f3f99cdd08eead74  6925  6901  2196  4484  2151  4354  281  281  11  89e918a366d0fbb4  include/cyber/hardware.hpp:41:40,include/cyber/storage.hpp:612:610,...
```

- `generated_at` + `head` is the record key: a repeated key replaces the
  previous line instead of duplicating it, so the window is order-stable.
- `symbol_total` is the sum of the per-header surface counts; `symbol_digest`
  is a compact digest of the sorted `header:count` pairs (churn with a flat
  total is visible in the digest but does not fail the trend).
- `header_surface` (schema 2) is the sorted `header:count:baseline` list for
  every header that has a manifest ratchet. It is what lets a trend failure
  name the header behind a drift, not just the total (the digest cannot).
  Schema 1 lines have no such field and are still read; the per-header check
  then reports `NODATA:no-header-counts` rather than passing.
- `*_baseline` fields are the manifest ratchets at the time of the run, so the
  check can tell growth from a reviewed baseline raise.
- Retention is the last 200 records (`FITNESS_HISTORY_RETENTION`).

The trend check compares the latest record with the record `N` positions
earlier (`FITNESS_TREND_WINDOW`, default 10; the whole file when shorter). For
symbol total, per header, and NODATA distinct/total, growth beyond the manifest
threshold fails unless the corresponding manifest baseline also rose by at
least the same delta - a baseline refresh is a recorded decision, not a hidden
violation. A per-header failure names the header, e.g.
`symbol-header-drift: include/cyber/foo.hpp grew +12 over 10-window (100->112),
baseline +0 (0->0), threshold +8`, and a header that grows while the total
stays flat (another header shrank) still fails. Shrinking or flat measures
pass, and test/ADR counts are reported for context only (test parity is already
a contract check). With no history file the family reports
`NODATA:no-history`; with one record, `NODATA:insufficient-history`; with only
schema 1 records, `NODATA:no-header-counts` - never a pass.

## CI

`.github/workflows/fitness.yml` runs on every push and pull request. It has two
jobs, both on `ubuntu-24.04` with a hard job timeout:

1. **make** - installs `g++-13`, `make`, `cmake`, `pkg-config`, `libsqlite3-dev`,
   `libssl-dev`, `libz3-dev`, `zlib1g-dev` and `libx11-dev` (the cyberui widget
   library links X11), then runs the gates in order:
   - `make -j$(nproc) check` - strict architecture fitness (fast failure),
   - `make -j$(nproc) test-bins` - build every test binary,
   - `make test-all` - run the whole suite; logs to `build/test-all.log`.
   `build/architecture-fitness-history.tsv` is restored before the gates with
   `actions/cache/restore@v4` (key `fitness-history-<ref>-<run_id>`,
   `restore-keys` `fitness-history-<ref>-` then `fitness-history-`) and saved
   after them with `actions/cache/save@v4`. Caches are immutable, so each run
   saves a fresh run-id key and restores the newest matching prefix; a PR can
   restore the base branch's history. A cache miss is not an error: the trend
   family then reports `NODATA:no-history`, never a pass.
   Artifacts: `build/architecture-fitness.json`,
   `build/architecture-fitness-history.tsv` and `build/test-all.log`.
2. **cmake** - configures `build/cmake`, builds it, and runs
   `ctest --output-on-failure` (the CMake registration mirrors `TEST_BINS`).
   Artifact: the ctest log.

No gate step uses `continue-on-error`; any non-zero exit fails the job. The
workflow is the CI call path for the same checks you run locally:

```bash
make check        # strict fitness only
make test-all     # fitness + every TEST_BINS binary (continue-on-failure summary)
make test-bins    # build the test binaries without running them
# CMake leg:
cmake -S . -B build/cmake -DCMAKE_BUILD_TYPE=Release
cmake --build build/cmake -j"$(nproc)"
ctest --test-dir build/cmake --output-on-failure
```

If a dependency is missing locally, the fitness gate reports
`NODATA:<reason>` rather than passing silently.

## Index

| ADR | Title | Status |
|-----|-------|--------|
| 0001 | Modular monolith with eleven planes (L0-L10) | Accepted |
| 0002 | Typed NODATA instead of zeros or guesses | Accepted |
| 0003 | Producer is never the judge; receipts are sealed | Accepted |
| 0004 | No global `-mavx2`: per-function targets plus runtime attestation | Accepted |
| 0005 | SQLite WAL with a single writer for the control ledger | Accepted |
| 0006 | Derive what can be rebuilt; store only the authority | Accepted |
| 0007 | Statistical gates are paired TOST/MDE/e-value, not point estimates | Accepted |
| 0008 | Offline deterministic proposer, real independent judge | Accepted |
| 0009 | Quality-diversity discovery archive with a fabrication gate | Accepted |
| 0010 | Frontier-arena experiment lineage and receipt authenticity | Accepted |
| 0011 | Project-memory 30-day archive retention (512 MiB bar stays unmet) | Accepted |
| 0012 | Epistemic context forager and deterministic observation masking | Accepted |
| 0013 | Homeostatic adaptive controller for the conductor's search knobs | Accepted |
| 0014 | Workspace sheaf obstruction gate and semantic interface extraction | Accepted |
| 0015 | Vacuity audit for proofs and role-flip critique receipts | Accepted |
| 0016 | Provider capability matrix and locality policy | Accepted |
| 0017 | Bit-packed replica-exchange (tempering) sampler | Accepted |
| 0018 | MCTS branch interference scoring | Accepted |
| 0019 | Belief state and clause-masked repair | Accepted |
| 0020 | Energy vector verifier | Accepted |
| 0021 | Bridge elicitation for multi-hop reasoning | Accepted |
| 0022 | Experiment receipt validation | Accepted |
| 0023 | Three-timescale homeostatic governor | Accepted |
| 0024 | Sheaf-aware EFE forager | Accepted |
| 0025 | Frontier planner and SubQ provider retirement | Accepted |
| 0026 | Cross-model embedding-space bridges (`LATENT-BUS`) | Accepted |
| 0027 | Dual-mode talker-reasoner kernel and three-zone context compiler | Accepted |
| 0028 | Knowledge mobilization and `SYNAPSE` bi-temporal memory | Accepted |
| 0029 | Frontier CPU-native physics/math kernels and sibling C++23 direct ingests | Accepted |
| 0030 | Clean-room reasoning engine ingestion (129-relation ontology, discovery engines, perspective synthesis) | Accepted |
| 0031 | Classical syntergic, GHRR/FHRR, 4-energy settling, and sparse reservoir/RLS kernels | Accepted |
| 0032 | Bounded recursive control spine (`RecursionBudget` & `depth=0` control) | Accepted |
| 0033 | Managed Vulkan `cyber-llama` companion fork with zero build-time coupling | Accepted |
| 0034 | 96-task multi-file benchmark and 8-chart layered SVG + 2× Retina PNG report contract | Accepted |
| 0035 | `cyber-llama` v3 HPC tuning profile for Zen+ (`znver1`) dual-CCX and RX 6600 (`RADV NAVI23`) Vulkan | Accepted |
| 0036 | `cyber-llama` ABI v5 Beyond-AR decoding, `CKV2` KV engine, native AVX2 physics, and 4-row FMA bridge | Accepted |
| 0037 | `cyber-llama` ABI v6 contrastive mobilization, adaptive speculative step, orthogonal `cvec`, and anti-echo repair | Accepted |
| 0038 | Long-horizon epoch ledger, sequential e-value R&D loop, and shadow speculative KV | Accepted |
| 0039 | Dynamic looped transformer (`ABI v7`), full-weight mobilizer, and fail-closed `cyber-llama` quiet-hours gate | Proposed |
| 0040 | Quiet-hours development toggle (explicit on/off switch for model work) | Accepted |
| 0041 | Classical amplitude-interference and mutual-information coupling kernels | Accepted |
| 0042 | Certified tensor-train (MPS) low-rank KV compression in `cyber-llama` | Accepted |
| 0043 | Closed-loop adaptive intelligence tuner for per-model runtime knobs | Accepted |
| 0044 | Classical dimensionality and model-geometry estimators (harness + sibling `cyber-llama`) | Accepted (kernel + tests observed; live model receipts pending) |
| 0045 | Classical tensor-train/MPS compression and braid-invariant fingerprints | Accepted (kernels + tests observed; production wiring pending) |
| 0046 | Total gap/assumption ledgers, typed setpoint registry, and deterministic controller arbitration | Accepted (kernels + tests observed; live actuator receipts pending) |
| 0047 | Strict `receipt.v3` validation, experiment receipts, SHACL core, and honest MCP surface | Accepted (validators/parsers + tests observed; live server receipts pending) |
| 0048 | Absolute-instant airlock tokens and independent-corpus honeypot gate | Accepted (header/source/tests present; live receipts pending) |
| 0049 | Mission-bootstrap/profile grants, rights-gated search ingest, and hugepage matched-control surface | Accepted (additive surfaces + tests present; live receipts pending) |
| 0050 | `cyber-llama` multi-hop full-weight inference, mobilization, verifier-gated reasoning, and rights-gated workspace harvest | Accepted (Plan 48 on disk + sibling prototypes observed; unregistered/unbuilt, live receipts `TARGET`) |
| 0051 | `cyber-llama` native reasoning engine, dynamic model support, and resource/scheduler control | Accepted (Plan 49 on disk + sibling prototypes observed; unregistered/unbuilt, live receipts `TARGET`) |
| 0052 | Adaptive spectral–tensor residual KV compression (STR-KV) | Accepted (Plan 50 on disk + existing KV/MPS/quant/geometry/planner primitives observed; `str_kv` codec unbuilt, live receipts `TARGET`) |
| 0053 | Unified refusal engine, canonical signatures, and bounded repeat escalation | Accepted (implementation + unit regressions observed; live sealed-cycle receipts `TARGET`) |
| 0054 | Deep engineering design plans synthesized per goal and persisted with evidence | Accepted (synthesizer, CLI and Conductor wiring tested; live sealed-cycle receipts `TARGET`) |
