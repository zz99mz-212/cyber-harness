# ADR-0036: `cyber-llama` ABI v5 Beyond-AR Decoding, `CKV2` KV Engine, Native AVX2 Physics, and 4-Row FMA Bridge

## Status

- **Date:** 2026-12-22
- **Status:** Accepted
- **Deciders:** Architecture / Inference & Kernels
- **Confidence:** medium (ABI v3/v4 parallel-session HPC baseline verified on disk across 24 SHA-sealed receipt rows; ABI v5 `G`/`H`/`I` live sweeps remain `TARGET` / `PENDING`)
- **Supersedes:** none (extends `ADR-0033`, `ADR-0034`, `ADR-0035`)

## Context

The verified `cyber-llama` ABI v3 and v4 sweeps in `reports/receipts/cyber_llama_hpc_sweep.jsonl` (24 SHA-256-sealed rows on AMD Ryzen 7 2700X `znver1` + Radeon RX 6600 `RADV NAVI23`) demonstrated substantial single-engine gains across `16` exported `cyber_llama_*` symbols:

- **Zen+ CCX pinning (`A_cpu_ccx_pinning`):** `single_ccx_4` (`pin_mode=0`) achieves **`18.63 tok/s`** CPU decode vs `all_phys_8` `15.37 tok/s` and `all_smt_16` `4.32 tok/s` (**`4.31×`** penalty under SMT contention); `all_phys_8` leads compute-bound prefill (`78.46 tok/s`).
- **Vulkan batch & KV precision (`B_vulkan_batch_ubatch`, `C_kv_type_flash_attn`, `D_long_context_scaling`):** `nb512_nub512` peaks prefill at **`7,209.70 tok/s`**, `q8_0 + FA1` reduces KV state bytes by **`-46.2%`** (`12,759,460 → 6,861,220 B`) with **`2.94×`** prefill vs `f16_fa1` and bit-exact `CKV1` round-trip (`restore_max_diff = 0`, `tamper_rejected = true`), and `n_ctx` scaling `4K → 32K` uses only `+153.18 MiB` VRAM delta (`6.11 GiB` remaining).
- **Parallel sessions & matched controls (`E_parallel_sessions`, `F_matched_controls`):** Zero-copy Zone-A prefix forks (`llama_memory_seq_cp`, strictly append-only) scale `P=1→2→4→8` up to **`631.08 tok/s`** aggregate decode (`4.54×` vs `P=1`) with **`42.14×`** prefill speedup vs unshared sequences; `kv_unified=1` cuts fork enqueue latency by **`2.19×`** (`159.1` vs `348.9 µs`) and intercepts partial-range `kv_unified=0` requests fail-closed (`-5`) instead of aborting.

Three architectural gaps remain for long-horizon reasoning and cross-model latent transfer inside the companion fork and `cyber-harness`:

1. **`CKV1` compression ratio headroom** on `q8_0` / `f16` KV tensors is near `1.00–1.08×` because raw quantized streams resist generic RLE/LZ77 without type-aware adaptive block coding, prefix sharing (`KvPrefixTree`), and salience retention policies (`KvSaliencePolicy`).
2. **Pure autoregressive single-token decode** leaves speculative self-verification, parallel tree search over zero-copy forks, Banach-contracted latent thinking loops, and KL-budgeted basin-escape sampling outside the deterministic C++ ABI boundary.
3. **Host-side linear algebra & physics** lack a unified native AVX2 path inside `cyber-llama` for Syntergic equilibrium, `GHRR 4×4`, Wilson plaquette contradiction defect, and Radix-2 FFT, while `cyber-harness`'s `embedding_bridge` can further cut matvec overhead with 4-row unrolled FMA without violating `ADR-0004`.

## Decision

Upgrade the isolated sibling `cyber-llama` extension surface from **ABI v4 (`16` symbols) to ABI v5 (`23` symbols, `+7` additions)** with strict backward compatibility for all v1–v4 symbols, zero build-time coupling inside `cyber-harness` (`dlopen` / `CYBER_LLAMA_LIB` per `ADR-0033`), and strict append-only KV semantics (`llama_memory_seq_rm` remains forbidden on Zone-A prefix handles):

1. **`CKV2` Adaptive 4-Mode Block Codec, `KvPrefixTree` & `KvSaliencePolicy`:**
   - Extend the lossless `"CKV1"` baseline with **`"CKV2"`** adaptive 4-mode block coding (per-block best-mode selection with raw/wire integrity checksums and fail-closed single-bit tamper rejection; exact `restore_max_diff = 0` requirement).
   - Provide **`KvPrefixTree`** content-addressed prefix indexing over append-only zero-copy `llama_memory_seq_cp` forks to reuse shared Zone-A prefixes across parallel sessions (`P ≥ 2`).
   - Enforce **`KvSaliencePolicy`** for bounded cold-tier retention / eviction scoring strictly on non-pinned Zone-B/C tails while preserving append-only Zone-A invariants and `kv_unified=0` partial-fork fail-closed rejection.
2. **Beyond-AR Decoding Primitives (Deterministic C++ Control):**
   - **`PromptLookupDrafter` + `speculative_verify_step`**: exact-distribution prompt-ngram drafting paired with batched target verification and lossless rejection sampling (zero distribution drift vs greedy/target sampling).
   - **`parallel_tree_search`**: bounded multi-branch expansion over zero-copy `fork_shared_prefix` handles and `batched_parallel_decode` in single Vulkan graph dispatches, scored by deterministic verifier hooks.
   - **`latent_think_loop`**: bounded iterative latent-state refinement guarded by **Banach contraction (`ρ < 1`)**, norm-band checks, and explicit step/wall caps (halts fail-closed on non-contractive steps, aligned with `ADR-0032`).
   - **`sample_basin_escape_v2`**: KL-budgeted anti-echo / disparate-bridge logit steering extending `cyber_llama_sample_basin_escape` with an explicit KL-divergence cap, finite-only guards, and `-inf` mask preservation.
3. **Native AVX2 Physics Kernels inside `cyber-llama` (Classical Only, `AGENTS.md` §7):**
   - Expose runtime-dispatched native CPU kernels (with exact scalar reference oracles for parity testing) covering: **Syntergic** Laplacian equilibrium field, **`GHRR 4×4`** non-commutative unitary binding, **Wilson plaquette** curvature / contradiction defect (`flat_defect` vs `contradiction_defect`), and **Radix-2 FFT** spectral analysis.
   - Strictly classical linear algebra on x86-64 CPUs: **zero** quantum-speedup, physical spacetime, or physical consciousness-field claims (`AGENTS.md` §7).
4. **`cyber-harness` AVX2 4-Row Unrolled FMA Embedding Bridge (`ADR-0004` compliant):**
   - Add 4-row unrolled FMA microkernels in `cyber-harness`'s embedding bridge scoped strictly behind per-function `target("avx2,fma")` attributes and runtime CPUID attestation (`ADR-0004` — zero global `-mavx2`/`-mfma`). Scalar oracle parity tests verify numerical drift stays within strict FP bounds.
5. **Receipt, Governance & Chart Contract (`ADR-0034` / `ADR-0035`):**
   - Register three forward-compatible v5 sweep families in `reports/receipts/cyber_llama_hpc_sweep.jsonl` (un-clamped, SHA-256-sealed):
     - `G_ckv2_vs_ckv1` (`codec`, `compression_ratio`, `raw_bytes`, `compressed_bytes`, `restore_max_diff`, `tamper_rejected`)
     - `H_beyond_ar_speculative_and_tree` (`metric`, `speedup_vs_ar`, `acceptance_rate`, `best_branch_score`)
     - `I_native_physics_wilson_and_fft` (`metric`, `flat_defect`, `contradiction_defect`, `avx2_vs_scalar_max_diff`)
   - Upgrade Chart `06` (`06_cyber_llama_hpc_and_kv_compression.svg/.png`) to render verified Sweeps `A–F` alongside live `G`/`H`/`I` badges (showing honest `NODATA:v5-pending` until sealed receipts land) and expand Chart `05`'s VRAM budget panel from `3` to all `5` local models (`lfm2.5-1.2b`, `nemotron-3-nano-4b`, `rnj-1`, `gemma-4-e4b`, `qwen3.5-9b`).
   - Document sibling repo invariants in `cyber-llama/AGENTS.md` and `cyber-llama/docs/CYBER_LLAMA_ARCHITECTURE.md`.

### Complete ABI v5 Symbol Surface (23 exported `cyber_llama_*` symbols)

- **v1 (5):** `cyber_llama_ext_abi_version`, `cyber_llama_probe_vulkan_vram`, `cyber_llama_eval_soft_prefix_gpu`, `cyber_llama_apply_latent_perturbation`, `cyber_llama_spectral_entropy_logits`
- **v2 (5):** `cyber_llama_kv_compress_snapshot`, `cyber_llama_kv_restore_snapshot`, `cyber_llama_kv_health_telemetry`, `cyber_llama_sample_basin_escape`, `cyber_llama_configure_fast_vulkan_params`
- **v3 (3):** `cyber_llama_probe_cpu_ccx_topology`, `cyber_llama_apply_ccx_thread_pinning`, `cyber_llama_configure_hpc_context`
- **v4 (3):** `cyber_llama_configure_parallel_hpc`, `cyber_llama_fork_shared_prefix`, `cyber_llama_batched_parallel_decode`
- **v5 (7):** `cyber_llama_kv_compress_ckv2`, `cyber_llama_kv_restore_ckv2`, `cyber_llama_speculative_verify_step`, `cyber_llama_parallel_tree_search`, `cyber_llama_latent_think_loop`, `cyber_llama_wilson_plaquette_score`, `cyber_llama_sample_basin_escape_v2`

## Consequences

- **Positive:** Unifies lossless KV compression/prefix reuse, Beyond-AR speculative/tree/latent decoding, and classical AVX2 physics behind one versioned `23`-symbol `dlopen` ABI while preserving `ADR-0004` portability and zero build-time link coupling inside `cyber-harness`. All v5 claims remain fail-closed (`NODATA:v5-pending`) until SHA-sealed sweep rows exist.
- **Negative:** Expands the sibling C ABI surface from `16` to `23` exported symbols, increasing ABI contract testing and stub-rejection coverage. `CKV2` encoding adds CPU framing cost whose net restore/save tradeoff vs `CKV1` must be proven empirically in Sweep `G`.
- **Backout:** Pin `cyber-llama` to ABI v4 (`16` symbols), fall back to `CKV1` / standard autoregressive decoding via `CYBER_LLAMA_LIB`, or disable the 4-row FMA dispatch path via runtime scalar fallback with zero schema breaks.

## Evidence

- Verified ABI v3/v4 receipt ledger: `reports/receipts/cyber_llama_hpc_sweep.jsonl` (24 SHA-256-sealed rows: `abi_v3_contract`, `A_cpu_ccx_pinning`, `B_vulkan_batch_ubatch`, `C_kv_type_flash_attn`, `D_long_context_scaling`, `abi_v4_contract`, `E_parallel_sessions`, `F_matched_controls`).
- Sibling ABI v4 header & architecture reference: `/home/mike/Documents/Github/cyber-llama/include/cyber_llama_ext.h` (`16` symbols verified prior to v5 expansion) and `/home/mike/Documents/Github/cyber-llama/docs/VULKAN_HPC_ARCHITECTURE.md`.
- Upgraded report renderer: `scripts/reports/generate_benchmark_report.py` (Charts `05` & `06` with `A–F` verified parsing and forward-compatible `G`/`H`/`I` `NODATA:v5-pending` badges).
- Related ADRs: `ADR-0004` (per-function AVX2 dispatch), `ADR-0031` (classical Syntergic/GHRR/4-energy kernels), `ADR-0032` (bounded recursive control spine), `ADR-0033` (managed Vulkan `cyber-llama` fork), `ADR-0034` (layered SVG + `2×` PNG report contract), `ADR-0035` (Zen+ / RX 6600 HPC tuning profile).
- Pending v5 sweep receipts (`G_ckv2_vs_ckv1`, `H_beyond_ar_speculative_and_tree`, `I_native_physics_wilson_and_fft`): `TARGET` / `NODATA:v5-pending`.
