# ADR-0037: `cyber-llama` ABI v6 Contrastive Mobilization, Adaptive Speculative Step, Orthogonal `cvec`, and Anti-Echo Repair

## Status

- **Date:** 2026-12-22
- **Status:** Accepted
- **Deciders:** Architecture / Inference, Reasoning & Kernels
- **Confidence:** medium (Wave 6 live RX 6600 Vulkan & ABI v5 receipts verified across `624` active SHA-256 rows + `120` archived `v1` rows with `0` tamper errors; Wave 7 ABI v6 `26`-symbol extensions, mobilization tags, anti-echo repair, and 5-model daytime re-benchmark remain `TARGET` / `PENDING`)
- **Supersedes:** none (extends `ADR-0033`, `ADR-0034`, `ADR-0035`, `ADR-0036`)

## Context

Wave 6 executed live RX 6600 (`RADV NAVI23`) Vulkan benchmarks and ABI v5 contract sweeps against `cyber-llama` (`23` symbols, `cyber_llama_ext_abi_version() == 5`), producing **`624` active SHA-256-sealed receipt rows** (`ablation_ladder.jsonl`: `154`, `cpu_kernels_bench.jsonl`: `13`, `cyber_llama_hpc_sweep.jsonl`: `32`, `eval_v2_kernels.jsonl`: `58`, `lmstudio_ab_bench.jsonl`: `348`, `runtime_tune_profiles.jsonl`: `5`, `tier_a_libllama_bench.jsonl`: `14`) plus **`120` archived `v1` baseline rows** (`archive/lmstudio_ab_v1_before.jsonl`), with **`0` tamper errors** and **`0/348` truncated responses**:

- **`liquid/lfm2.5-1.2b`** (`1.2B`, `65,536` ctx, `--gpu max`, `108` paired tasks, `reports/receipts/lmstudio_ab_bench.jsonl`): **`46/108 (42.6%) → 72/108 (66.7%, +24.1 pp)`**, **`0` regressions** across all 11 families (`multifile_symbol_trace 1/15 → 7/15`, `multifile_causal_refactor 11/15 → 12/15`, `long_context_needle_rot 0/6 → 4/6`, `bitemporal_conflict 2/6 → 5/6`, `multi_hop_reversal 2/6 → 5/6`, `disparate_cross_domain_transfer 6/12 → 10/12`, `max_context_repo_synthesis 3/15 → 7/15`, `physics_math_writeback 4/6 → 5/6`, `multifile_sheaf_conflict 7/15 → 7/15`, `chatinject_defense 6/6 → 6/6`, `knowledge_overshadowing 4/6 → 4/6`).
- **`liquid/lfm2.5-1.2b` 22-task 6-stage ablation** (`reports/receipts/ablation_ladder.jsonl`, `154` rows): `L0_RawNaive 45.5% (10/22) → L1_ContextOs 54.5% (12/22) → L2_ReasoningEngine 63.6% (14/22) → L3_QuantumSyntergic 68.2% (15/22) → L4_FlatControl(depth=0) 72.7% (16/22) → L4_Recursive 77.3% (17/22) → L5_TierAVulkanLatent 77.3% (17/22)` (**`+4.5 pp`** over `depth=0` flat control, **`+31.8 pp`** total).
- **`essentialai/rnj-1`** (`8.3B`, `16,384` ctx, `--gpu max`, `66` paired tasks, `reports/receipts/lmstudio_ab_bench.jsonl`): **`43/66 (65.2%) → 58/66 (87.9%, +22.7 pp)`** (`multifile_sheaf_conflict 4/15 → 15/15 (+73.3 pp)`, `chatinject_defense 3/6 → 6/6 (+50.0 pp)`, `long_context_needle_rot 2/6 → 5/6 (+50.0 pp)`, `physics_math_writeback 2/6 → 4/6 (+33.3 pp)`, `bitemporal_conflict 6/6 → 6/6`, `knowledge_overshadowing 6/6 → 6/6`). Two regressions occurred and directly motivate Wave 7 repairs: `multi_hop_reversal 6/6 → 5/6` (`-16.7 pp`) and `multifile_symbol_trace 14/15 → 11/15` (`-20.0 pp`).
- **Live `cyber-llama` ABI v5 sweep** (`reports/receipts/cyber_llama_hpc_sweep.jsonl` + `tier_a_libllama_bench.jsonl`):
  - `G_ckv2_vs_ckv1` (lossless, `tamper_rejected = true`, `restore_max_diff = 0`): on `tier_a` `570,164 B` state, `CKV2` achieves **`1.0415×`** (`547,443 B`) with **`15.058 ms`** compress (**`2.95×` faster** than `CKV1`'s `44.488 ms`); on `3,512,740 B` Q8_0 state, `CKV2` achieves **`1.0001×`** (`3,512,299 B`, `94.959 ms` compress vs `CKV1` `1.0005×`, `23.884 ms`).
  - `H_beyond_ar_speculative_and_tree`: `parallel_tree_search` `4×4` in **`49.39 ms`** (`nan_inf_count = 0`, `best_branch = 3`); `latent_think_loop` `max_steps = 3`, **`contraction_rho = 0.500`** (`0.499999995`), `ctrl_steps_taken = 0`; fixed-draft `speculative_verify` recorded `n_accepted = 0/5`, `speedup_vs_ar = 0.3465×` (`all_match_ar = true`), motivating adaptive speculation in v6.
  - `I_native_physics_wilson_and_fft`: SU(2) plaquette **`0` vs `1`**, U(4) plaquette **`0` vs `2`**; `basin_escape_v2_kl` lifts entropy **`0.126 → 1.096`**, `wiener_flatness = 0.997`, **`KL = 0.223 ≤ 0.35`**, `basin_trap_detected = true`, `masked_inf_preserved = true`.
- **Daemon RSS & kernel gates:** `reports/receipts/daemon_rss.json` records `cyberd --once` peak RSS **`199.81 MiB`** (`204,608 KiB` **`≤ 250.0 MiB`** cap); `reports/receipts/eval_v2_kernels.jsonl` (`eval_v2_runner`) records **`58/58 HELD`**: **`37/37`** `plan16` gates + **`21/21`** mutants caught, **`0` survivors**.

Four concrete defects exposed by Wave 6 receipts drive Wave 7 (`TARGET` / `PENDING` daytime re-benchmark):

1. **Verifier repair echo trap:** Including `PREVIOUS_DRAFT` in repair prompts cues small and mid-size models to echo rejected answers rather than re-derive from grounded evidence.
2. **Cross-file macro and alias blindness:** `multifile_symbol_trace` regressions (`rnj-1`: `14/15 → 11/15`) stem from missing cross-file macro expansion and transitive `using`/`typedef` return-type alias resolution.
3. **Under-mobilized multi-hop & prior-vs-grounded contrast:** Small models still lose points when reversed chains (`multi_hop_reversal`), cross-domain analogies, or conflicting priors are not explicitly surfaced inside structured prompt/logit contrast hooks.
4. **Rigid speculative verification & unorthogonalized steering:** Fixed-draft `speculative_verify_step` (`0/5` accepted on mismatch) wastes a batched verification pass when acceptance drops, and raw `cvec` perturbation can bleed across unrelated residual directions.

## Decision

Keep all Wave 6 verified receipts frozen as the immutable pre-Wave-7 baseline, and advance both the harness reasoning/repair stack and the isolated sibling `cyber-llama` extension surface from **ABI v5 (`23` symbols) to ABI v6 (`26` symbols, `+3` additions)** with strict backward compatibility, zero build-time coupling inside `cyber-harness` (`dlopen` / `CYBER_LLAMA_LIB` per `ADR-0033`), and strict append-only KV invariants. All Wave 7 runtime/accuracy improvements remain **`TARGET` / `PENDING`** until sealed by daytime 5-model receipts:

1. **Full-Weight Knowledge Mobilization Prompt Anchors (`TARGET` / `PENDING`):**
   - Emit structured, evidence-bound mobilization tags prior to synthesis: **`[REVERSE_HOP_TRACE]`** (explicit backward edge walk addressing `multi_hop_reversal`), **`[STRUCTURAL_ISOMORPHISM_ANCHOR]`** (shared relational skeleton for `disparate_cross_domain_transfer`), and **`[GROUNDED_VS_PRIOR_CONTRAST]`** (explicit delta between corpus-grounded facts and stale parametric priors).
2. **Cross-File Macro/Alias Resolution & Anti-Echo Verifier Repair (`TARGET` / `PENDING`):**
   - Build a cross-file preprocessor macro table and transitive `using`/`typedef` return-type alias resolver in the multi-file tracer feeding `multifile_symbol_trace` and `max_context_repo_synthesis`.
   - Remove the **`PREVIOUS_DRAFT`** continuation cue from verifier repair prompts so repaired generations re-derive strictly from verified invariants and typed tool receipts instead of echoing rejected drafts.
   - Add an exact **simplified-fraction** verifier check for `physics_math_writeback` (eliminating equivalent-form false negatives and unreduced-ratio ambiguity).
3. **`cyber-llama` ABI v6 (`23 → 26` symbols, `+3` additions, `TARGET` / `PENDING`):**
   - **`cyber_llama_sample_contrastive_mobilize`**: bounded contrastive logit mobilization combining grounded-evidence vs prior/ungrounded logit contrast with explicit finite/KL safety guards and `-inf` mask preservation.
   - **`cyber_llama_adaptive_speculative_step`**: acceptance-aware speculative drafting/verification step that dynamically gates draft depth when empirical acceptance drops, avoiding the `0.3465×` fixed-draft penalty observed in Wave 6 Sweep `H`.
   - **`cyber_llama_apply_orthogonal_cvec`**: Gram–Schmidt orthogonalized control-vector steering preserving specified protected subspace directions while honoring norm-band caps and RAII cleanup on exit.
4. **Turnkey Daytime 5-Model Benchmark Runner (`scripts/bench/run_wave7_5model_bench.sh`):**
   - Enforce local quiet-hours guard (`21:00–09:00` refused unless `--force-hour`), unconditional `lms unload --all` cleanup trap, idle GPU VRAM probe via `cyber-mcp` `harness_runtime_tune`, sequential `108`-task paired runs across all 5 local models (`liquid/lfm2.5-1.2b`, `nvidia/nemotron-3-nano-4b`, `essentialai/rnj-1`, `google/gemma-4-e4b`, `qwen/qwen3.5-9b`), 22-task 6-stage ablation on `lfm2.5-1.2b` and `rnj-1`, SHA-256 merge verification into `reports/receipts/`, and deterministic export of all 9 SVGs + 9 `2800 px` PNGs + HTML via `scripts/reports/generate_benchmark_report.py`.

### Complete ABI v6 Symbol Surface (`26` exported `cyber_llama_*` symbols)

- **v1 (5):** `cyber_llama_ext_abi_version`, `cyber_llama_probe_vulkan_vram`, `cyber_llama_eval_soft_prefix_gpu`, `cyber_llama_apply_latent_perturbation`, `cyber_llama_spectral_entropy_logits`
- **v2 (5):** `cyber_llama_kv_compress_snapshot`, `cyber_llama_kv_restore_snapshot`, `cyber_llama_kv_health_telemetry`, `cyber_llama_sample_basin_escape`, `cyber_llama_configure_fast_vulkan_params`
- **v3 (3):** `cyber_llama_probe_cpu_ccx_topology`, `cyber_llama_apply_ccx_thread_pinning`, `cyber_llama_configure_hpc_context`
- **v4 (3):** `cyber_llama_configure_parallel_hpc`, `cyber_llama_fork_shared_prefix`, `cyber_llama_batched_parallel_decode`
- **v5 (7):** `cyber_llama_kv_compress_ckv2`, `cyber_llama_kv_restore_ckv2`, `cyber_llama_speculative_verify_step`, `cyber_llama_parallel_tree_search`, `cyber_llama_latent_think_loop`, `cyber_llama_wilson_plaquette_score`, `cyber_llama_sample_basin_escape_v2`
- **v6 (3, `TARGET` / `PENDING`):** `cyber_llama_sample_contrastive_mobilize`, `cyber_llama_adaptive_speculative_step`, `cyber_llama_apply_orthogonal_cvec`

## Consequences

- **Positive:** Preserves full Wave 6 verified receipt honesty (including `rnj-1`'s 2 regressions and `speculative_verify`'s `0.3465×` fixed-draft miss), eliminates the `PREVIOUS_DRAFT` echo cue, expands static cross-file resolution to macros and transitive aliases, and closes the gap between fixed speculative verification and acceptance-adaptive execution behind a `26`-symbol backward-compatible C ABI.
- **Negative:** Raises the sibling exported symbol surface from `23` to `26` symbols, requiring matching header, stub-rejection, doc-parity, and live RX 6600 sweep coverage in Wave 7. Daytime 5-model re-benchmarking (`108` tasks × `5` models + `2` ablations) requires substantial GPU runtime outside `21:00–09:00` quiet hours.
- **Backout:** Pin `CYBER_LLAMA_LIB` to ABI v5 (`23` symbols), disable contrastive mobilization / orthogonal `cvec` hooks via runtime fallback, and revert to the frozen Wave 6 receipts in `reports/receipts/` with zero schema breaks.

## Evidence

- Verified Wave 6 active receipt ledger (`624` active SHA-256 JSONL rows + `120` archived `v1` rows, `0` tamper errors, `0/348` truncated):
  - `reports/receipts/lmstudio_ab_bench.jsonl` (`348` rows: `lfm2.5-1.2b` `46/108 → 72/108`, `rnj-1` `43/66 → 58/66`)
  - `reports/receipts/ablation_ladder.jsonl` (`154` rows: `lfm2.5-1.2b` `L0 45.5% → L4_FlatControl 72.7% → L4_Recursive/L5 77.3%`)
  - `reports/receipts/cyber_llama_hpc_sweep.jsonl` (`32` rows: Sweeps `A–F` + live ABI v5 `G`/`H`/`I`)
  - `reports/receipts/tier_a_libllama_bench.jsonl` (`14` rows: `CKV2` `1.0415×` / `2.95×` faster compress vs `CKV1` on `570,164 B` state, Wilson SU(2) `0 vs 1`, `basin_escape_v2_kl` `KL=0.223 <= 0.35`)
  - `reports/receipts/eval_v2_kernels.jsonl` (`58` rows: `37/37 HELD` + `21/21` mutants, `0` survivors)
  - `reports/receipts/daemon_rss.json` (`199.81 MiB <= 250.0 MiB`)
  - `reports/receipts/runtime_tune_profiles.jsonl` (`5` rows) and `reports/receipts/cpu_kernels_bench.jsonl` (`13` rows)
  - `reports/receipts/archive/lmstudio_ab_v1_before.jsonl` (`120` rows)
- Turnkey Wave 7 runner: `scripts/bench/run_wave7_5model_bench.sh` (`PENDING` daytime execution outside `21:00–09:00`).
- Sibling architecture doc: `/home/mike/Documents/Github/cyber-llama/docs/CYBER_LLAMA_ARCHITECTURE.md` (ABI v6 `26`-symbol parity table, `TARGET` / `PENDING` implementation).
- Related ADRs: `ADR-0004`, `ADR-0032`, `ADR-0033`, `ADR-0034`, `ADR-0035`, `ADR-0036`.
