# Evolution workflow tools

Operational helpers for persistent, receipt-backed self-evolution campaigns.

## `sealed_commit_supervisor.py`

The P0–P6 pipeline writes a sealed candidate to the working tree and emits an
independent P6 receipt, but does not commit. This supervisor watches a
campaign's control DB and P6 receipt ledger, verifies the on-disk target still
matches the sealed `result_sha256`, and commits only that target with the
sealed cycle and receipt digest in the commit message. It refuses to commit
unsealed, mismatched, out-of-repo or unrelated changes. It exits when its
`--watch-pid` (the campaign `cyberd` process) disappears.

```bash
scripts/evolution/sealed_commit_supervisor.py \
  --repo <repo> --control-db <run>/control.db \
  --p6-ledger <run>/p6_independent_receipts.jsonl \
  --state <run>/sealed_commit_state.json --log <run>/sealed_commit_supervisor.log
```

## `build_coverage_matrix.py`

Scans both repositories' source modules and planes and maps each to one or
more manifest/research-plan goals (`COVERED`) or to an explicit typed
`NODATA:non-goal:<reason>`. It emits `coverage_matrix.tsv` and
`coverage_summary.json` under `--out-dir`. Re-run after research/meta cycles
so newly proposed architecture plans are reflected.

```bash
scripts/evolution/build_coverage_matrix.py \
  --harness-repo . --llama-repo ../cyber-llama \
  --harness-goals .cyber/evolution/goals_harness.tsv \
  --llama-goals .cyber/evolution/goals_cyber_llama.tsv \
  --harness-arch-db .cyber/architecture_ledger.db \
  --llama-arch-db ../cyber-llama/.cyber/architecture_ledger.db \
  --out-dir .cyber/evolution
```
