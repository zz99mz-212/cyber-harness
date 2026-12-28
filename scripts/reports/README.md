# Benchmark report generator (9-chart HTML + SVG + 2x PNG)

Deterministic, fail-closed report pipeline. Reads persisted receipts in
`reports/receipts/` (and `reports/receipts/archive/`), verifies every JSONL row's
trailing `receipt_sha256`, and aborts with a non-zero exit code on any parse error,
missing digest field, or digest mismatch.

## Commands

```bash
python3 scripts/reports/generate_benchmark_report.py
python3 scripts/reports/render_png_exports.py
```

`generate_benchmark_report.py` writes:

- 9 layered SVGs: `reports/charts/svg/01..09_*.svg`
- 9 2x PNGs (headless Chrome, falling back to rsvg/cairosvg/ImageMagick):
  `reports/charts/png/01..09_*.png`
- Standalone HTML report: `reports/cyber_harness_frontier_benchmark_report.html`

Useful flags: `--receipts-dir`, `--charts-dir`, `--png-dir`, `--html-out`, `--no-png`,
`--png-scale`, `--png-width`. The PNG exporter also supports `--svg/--png` single-file
mode, `--svg-dir/--png-dir` directory mode, `--json`, and verifies PNG magic/IHDR/dimensions.

## ABI v7 receipt integration

No live ABI v7 receipts are present as of Wave 11F. Charts 06 and 08 render an explicit
`NODATA:v7-live-receipts-pending · PENDING_WAVE12` annotation (no fabricated bars).

When live v7 receipts land in `reports/receipts/`, re-run the two commands above. The
reporter already parses:

- `tier_a_libllama_bench.jsonl`: metrics `looped_transformer_k1_vs_k3_v7`,
  `loop_contrast_v7`, `vram_parallel_cap_v7`, `sleep_window_v7` (`ext_abi_version >= 7`)
- `cyber_llama_hpc_sweep.jsonl`: rows with `abi_version >= 7`, `abi_v7_contract`, `L_*`
  sweeps, or loop/contrast/sleep/vram fields
- `lmstudio_ab_bench.jsonl` (and dedicated `cyber_llama_ab_bench.jsonl` /
  `cyber_llama_ab_v4_bench.jsonl`): cyber-llama A/B rows detected via
  `server_label`/`backend`/`runtime`/`provider`, or `abi_version >= 7`. Historical
  LM Studio rows remain separated for the V1–V3 evolution baseline.

Every new JSONL row must keep the exact trailing `,"receipt_sha256":"<64-hex>"}` format;
the canonical payload is the line with that trailing field removed and closed by `}`.
