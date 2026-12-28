# ADR-0038: Long-Horizon Epoch Ledger, Sequential e-Value R&D Loop, and Shadow Speculative KV

## Status

- **Date:** 2026-12-22
- **Status:** Accepted
- **Deciders:** Architecture / Control, Storage, Inference & Metrology
- **Confidence:** medium (Wave 6/7 live receipts and live Vulkan ABI v6 `contrastive_mobilize_v6`/`orthogonal_cvec_v6` verified on disk; Wave 9 modules `long_horizon_ledger`, `rd_experiment_loop`, `long_horizon_kv`, `vulkan_scheduler`, and `long_horizon_bench` plus ABI v7 roadmap remain `TARGET` / `WAVE_9_IN_PROGRESS`)
- **Supersedes:** none (extends `ADR-0005`, `ADR-0007`, `ADR-0032`, `ADR-0033`, `ADR-0035`, `ADR-0036`, `ADR-0037`)

## Context

The 29-prompt session traceability audit (`plans/recon/R48-29-prompt-audit-and-long-horizon-rd-roadmap.md`) and live Wave 6 / Wave 7 / ABI v6 receipts expose four concrete long-horizon gaps that single-shot benchmarks and stateless sweeps cannot solve:

1. **Multi-turn and cross-epoch amnesia:** While Wave 6 (`lfm2.5-1.2b`: `46/108 → 72/108`, `rnj-1`: `43/66 → 58/66`) and Wave 7 (`lfm2.5-1.2b`: `46/108 → 73/108 = 67.6%`, `bitemporal 6/6`, `disparate 11/12`) validate single-episode context curation, long-horizon engineering across 50+ turns requires a tamper-evident, compactable epoch ledger (`long_horizon_ledger`) and a matching offline/online 50-turn benchmark (`long_horizon_bench`).
2. **Ad-hoc R&D promotion risk:** Without pre-registered specs, matched controls (`depth=0`, `PDR=false`, `unshared prefill`), and anytime-valid sequential stopping, repeated parameter sweeps risk p-hacking or promoting regressions (e.g., Wave 7 `physics_math_writeback 4/6` vs Wave 6 `5/6`, and `L4_Recursive 16/22 == L4_FlatControl 16/22`).
3. **Structured speculative rollback overhead & multi-turn KV thrashing:** Live ABI v6 `K_v6_adaptive_speculative` (`reports/receipts/cyber_llama_hpc_sweep.jsonl`, `sha256: 2482844ed397`) improved miss-case speedup from `0.3465×` to `1.0403×`, but structured drafting remained at `0.7453×` (`262.7 ms` vs `195.8 ms` AR) due to rollback copy overhead. Likewise, `contrastive_mobilize_v6` succeeded on `tier_a` (`730 → 47730`, `KL=0.49999997`), while `orthogonal_cvec_vulkan` logged `shift_l2=0` (`91d0a46afbc1`) vs `tier_a`'s `shift_l2=109.147` (`199f1e58df0b`).
4. **Unscheduled multi-session Vulkan VRAM contention:** Concurrent multi-turn sessions and dual-slot contrastive decoding on an `8 GiB` RX 6600 (`RADV NAVI23`) require explicit VRAM admission control, Wave32-aligned dynamic continuous batching, and prefix-affinity routing to avoid cold re-prefill and device loss.

## Decision

Establish five decoupled, fail-closed subsystems governing long-horizon autonomy and `cyber-llama` ABI v6 → v7 evolution (`plans/plans/41-LONG-HORIZON-AUTONOMOUS-RD-AND-CYBER-LLAMA-ENGINE.md`, tasks `LH-01..LH-24`), keeping zero build-time `libllama` coupling inside `cyber-harness` (`ADR-0033`):

1. **`long_horizon_ledger`** (`include/cyber/long_horizon_ledger.hpp`, `src/control/long_horizon_ledger.cpp`, `tests/test_long_horizon_ledger.cpp`):
   - Append-only SHA-256 hash-chained epoch log supporting deterministic invariant-preserving compaction, single-field tamper rejection (fail closed), binary round-trip equivalence, and rolling cross-epoch drift alerts emitting typed `NODATA:<reason>` when history is insufficient.
2. **`rd_experiment_loop`** (`include/cyber/rd_experiment_loop.hpp`, `src/control/rd_experiment_loop.cpp`, `tests/test_rd_experiment_loop.cpp`):
   - Pre-registered experiment runner with frozen `spec_sha256`, anytime-valid sequential e-values (safe betting martingale / kill-line transitions), mandatory matched controls, and hard `producer != judge` enforcement refusing self-graded `ADOPT` transitions (`FAIL:producer-is-judge`).
3. **`long_horizon_bench`** (`benchmarks/long_horizon/tasks_50turn.jsonl`, `tools/long_horizon_bench.cpp`):
   - Deterministic 50-turn multi-turn benchmark (delayed bi-temporal updates, cross-turn symbol renames, stale-prior traps, and contradictory constraints) runnable `--offline` with paired `ledger=ON` vs `ledger=OFF` controls and SHA-256 JSONL receipts.
4. **`long_horizon_kv`** (sibling `cyber-llama`: `include/cyber_llama/kv_engine.hpp`, `src/cyber/kv_engine.cpp`, `include/cyber_llama/beyond_ar.hpp`, `src/cyber/beyond_ar.cpp`):
   - Shadow speculative zero-copy rollback (`seq_pos` watermarks + delta side-buffer targeting structured `speedup_vs_ar >= 1.15×` with `all_match_ar == true`), checksum-verified multi-turn `CKV2` ring buffer with pinned prefix protection, and `ContrastiveDualSlot` shared-prefix contrastive execution.
5. **`vulkan_scheduler`** (sibling `cyber-llama`: `include/cyber_llama/hpc_vulkan.hpp`, `src/cyber/hpc_vulkan.cpp`):
   - Dynamic RDNA2 (`NAVI23`) Wave32-aligned continuous-batching scheduler with `8 GiB` VRAM high-watermark admission control (typed `NODATA:vram-budget-exceeded`), longest-prefix-affinity KV slot routing, and live diagnosis/fix of the `orthogonal_cvec_vulkan` `shift_l2=0` defect.

## Consequences

- **Positive:** Turns single-shot harness gains into auditable, tamper-resistant 50-turn autonomy; prevents post-hoc threshold gaming via frozen `spec_sha256` and sequential e-values; eliminates unnecessary full KV memcpy on speculative rejections and duplicate prefix prefills in contrastive/multi-turn serving; provides an explicit, backward-compatible ABI v6 → v7 evolution path (`LH-21..LH-24`) with pre-registered kill gates (`KG-41-1..6`) and cut-wires (`CW_41_01..12`).
- **Negative:** Adds 3 new `cyber-harness` modules/suites (`long_horizon_ledger`, `rd_experiment_loop`, `long_horizon_bench`) requiring Make/CMake parity, ASan+UBSan checks, and RSS monitoring against the `250.0 MiB` cap. Shadow KV delta buffers and `CKV2` ring slots consume bounded extra VRAM/RAM that must stay within the `8 GiB` RX 6600 admission watermark.
- **Backout:** Disable `long_horizon_ledger` / `rd_experiment_loop` promotion flags, keep `PDR=false` by default, fall back to `K_v6` miss-only speculative gating or AR decoding (`CYBER_LLAMA_LIB` ABI v6 pinned), and retain frozen Wave 6 receipts in `reports/receipts/`.

## Evidence

- Prompt traceability & receipt audit: `plans/recon/R48-29-prompt-audit-and-long-horizon-rd-roadmap.md` (`29` session prompts + `#30` concurrent addendum).
- Execution roadmap: `plans/plans/41-LONG-HORIZON-AUTONOMOUS-RD-AND-CYBER-LLAMA-ENGINE.md` (`LH-01..LH-24`, `KG-41-1..6`, `CW_41_01..12`).
- Verified active receipts (`reports/receipts/`, `630` active SHA-256 rows + `480` archived rows):
  - `reports/receipts/lmstudio_ab_bench.jsonl` (`348` rows), `ablation_ladder.jsonl` (`154` rows)
  - `reports/receipts/cyber_llama_hpc_sweep.jsonl` (`36` rows incl. `abi_v6_contract`, `J_v6`, `K_v6`)
  - `reports/receipts/tier_a_libllama_bench.jsonl` (`16` rows incl. `contrastive_mobilize_v6`, `orthogonal_cvec_v6`)
  - `reports/receipts/eval_v2_kernels.jsonl` (`58/58 HELD`, `21/21` mutants), `daemon_rss.json` (`199.81 MiB ≤ 250.0 MiB`), `self_check.json` (`51/53`, `0` failures).
- Related staged Wave 7 receipt: `/tmp/opencode/lm_bench/w7_lfm/lmstudio_ab_bench.jsonl` (`216` rows, `sha256: b77745bb06ea9f90`, `46/108 → 73/108 = 67.6%`).
- Related ADRs: `ADR-0005`, `ADR-0007`, `ADR-0032`, `ADR-0033`, `ADR-0035`, `ADR-0036`, `ADR-0037`.
