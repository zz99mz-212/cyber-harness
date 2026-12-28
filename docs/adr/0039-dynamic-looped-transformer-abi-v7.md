# ADR-0039: Dynamic Looped Transformer (`ABI v7`), Full-Weight Mobilizer, and Fail-Closed `cyber-llama` Quiet-Hours Gate

## Status

- **Date:** 2026-12-22
- **Status:** Proposed (harness `full_weight_mobilizer`/`context_turn_os` kernels + tests and sibling `looped_transformer` source/tests observed; live ABI v7 Vulkan receipts and zero-LM-Studio cutover remain pending)
- **Deciders:** Architecture / Inference, Cognition, Control & Metrology
- **Confidence:** low (primary-source synthesis completed in `R49` and `Plan 42`; live runtime receipts for `cyber_llama_check_sleep_window`, ABI v7 looped decode and zero-LM-Studio routing cutover remain `TARGET` / unmeasured until daytime SHA-256 receipts exist)
- **Supersedes:** none (extends `ADR-0033`, `ADR-0036`, `ADR-0037`, `ADR-0038`)

## Context

Primary-source frontier research (`plans/recon/R49-looped-transformer-and-full-weight-frontier.md`) combined with Wave 6/7/ABI-v6 receipts (`ADR-0037`, `ADR-0038`) exposes four structural requirements for the next inference generation:

1. **Test-time depth without `K×` KV explosion or CoT bloat:** Natively looped transformers (`Inkling 2 Mini` 24 physical / 48 logical layers via `[6–17]×3` with variable `1..5` pass checkpoints; `Ouro` `arXiv:2510.25741`; `Huginn` `arXiv:2502.05171`) and training-free ODE/Runge–Kutta/Heun looping (`arXiv:2605.23872`) improve internal reasoning depth, but naive looping drifts out-of-distribution, duplicates KV cache by `K×`, and corrupts in-place **ShortConv/SSM** recurrent states (e.g., `LFM2` `arXiv:2511.23404`) if intermediate passes commit state.
2. **Parametric mobilization beyond prompt-basin following:** Wave 6 `lfm2.5-1.2b` plateaued at `knowledge_overshadowing 4/6 → 4/6` and `rnj-1` regressed on `multi_hop_reversal 6/6 → 5/6` (`ADR-0037`). Prompt curation alone cannot defeat Knowledge Overshadowing (`arXiv:2407.08039`), the Reversal Curse (`arXiv:2309.12288`), or draft-echo bias; it requires cross-pass logit contrast (`DoLa-on-Loops`, adapted from `arXiv:2309.03883`), `CAD` (`arXiv:2305.14739`), `CFG` (`arXiv:2306.17806`), orthogonalized `CAA`/`ITI` (`arXiv:2312.06681`, `arXiv:2306.03341`), Step-Back (`arXiv:2310.06117`), GenRead (`arXiv:2209.10063`), and draft-free anti-echo `CoVe` (`arXiv:2309.11495`).
3. **Single local inference authority (zero LM Studio dependency):** Production routing must consolidate 100% onto sibling `cyber-llama` (`libllama.so` ABI v7 via `dlopen` + `llama-server` on `:8080`) with zero runtime dependency on LM Studio binaries, SDKs, or HTTP endpoints.
4. **Native fail-closed quiet-hours enforcement:** Local GPU/CPU execution must be refused natively during `21:00–09:00` local time with the typed token **`NODATA:local-model-forbidden-quiet-hours`** before any VRAM allocation or kernel dispatch occurs (matching `include/cyber/model_tuning.hpp:84` and `include/cyber/runtime.hpp:470-472`).

## Options considered

1. **Adopt `cyber-llama` ABI v7 `looped_transformer` + `full_weight_mobilizer` behind `hybrid_model_router` and `cyber_llama_check_sleep_window` (chosen):** Keeps zero build-time `libllama` coupling inside `cyber-harness` (`ADR-0033`), eliminates LM Studio entirely, prevents `K×` KV explosion via shared/gated/Loop-Behind KV policies, enforces final-pass-only ShortConv/SSM commits, and gates every claim with matched controls (`loops=1`, `contrast_beta=0`, `mobilizer=OFF`).
2. **Naive multi-pass layer looping with duplicated KV caches and LM Studio fallback:** Rejected — blows past the `8 GiB` RX 6600 VRAM budget, causes hidden-state drift and ShortConv double-shifting, and preserves an external third-party runtime dependency with weaker telemetry/ABI guarantees.
3. **Do nothing (prompt-only RAG + explicit CoT verbosity):** Rejected — leaves `knowledge_overshadowing`, `multi_hop_reversal`, `orthogonal_cvec_vulkan` (`shift_l2=0`), and structured speculative rollback (`0.7453×`) unresolved while bloating context windows.

## Decision

Standardize Wave 10–12 local inference and parametric mobilization on five explicit contracts (`plans/plans/42-DYNAMIC-LOOPED-TRANSFORMER-AND-FULL-WEIGHT-MOBILIZATION.md`, tasks `LT-01..LT-12`), keeping zero build-time `libllama` coupling in `cyber-harness`:

1. **`looped_transformer` (`cyber-llama` ABI v7 extension, `dlopen` loaded):**
   - Execute bookend-partitioned looped cores (`[0..L_s-1]`, `[L_s..L_e] × P` with `P ∈ {1..5}`, `[L_e+1..L-1]`) supporting natively looped checkpoints and training-free ODE retrofitting (`DAMPED_EULER` anchored Banach convex damping `(1 - α_p) h_anchor + α_p B(h^(p))`, `HEUN_RK2` midpoint sub-stepping, `ANDERSON_M2`, plus RMS/L2 norm matching and MoE layer-mode dispatch).
   - Enforce **`O(1)` depth KV policy** (`MELT`-style shared/gated KV `arXiv:2605.07721`, `FlashLoop`-style lazy/residual KV `arXiv:2609.29812`, or `Loop-Behind` 1-loop KV readout `github.com/XijieGo/LoopBehind`) and Continuous Depth Batching compatibility (`arXiv:2608.09444`).
   - Enforce **final-pass-only ShortConv/SSM state commit**: intermediate passes (`p < P-1`) run against read-only shadow recurrent state; persistent recurrent/conv state mutates **strictly on `p = P-1`**.
   - Emit explicit `kv_bytes_looped / kv_bytes_base` and reject budget overruns fail-closed (`NODATA:vram-budget-exceeded`).
2. **`full_weight_mobilizer` (`cyber-harness` L3 + `cyber-llama` ABI v7 sampler hook):**
   - Expose **cross-pass logit contrast (`DoLa-on-Loops`)** contrasting `z^(P)` against `z^(1)` inside the adaptive plausibility mask `V_head = {y : P^(P)(y) ≥ α · max P^(P)}` (`α = 0.1`), bounded `β ≥ 0` (`β = 0` matched control), preserving `-inf` masks verbatim, enforcing `nan_inf_count == 0`, and capping `KL(P̃ ∥ P^(P)) ≤ kl_max`.
   - Combine evidence-bound Step-Back, corpus-verified GenRead, `CAD`/`CFG` contrast, `[REVERSE_HOP_TRACE]`, overshadowing anticipation, **draft-free anti-echo `CoVe`** (no `PREVIOUS_DRAFT` cue), and repaired orthogonalized `CAA`/`ITI` steering (`shift_l2 > 0`, `ortho_cosine <= 1e-6`, RAII clear).
3. **`context_turn_os` (L3 context & prefix manager):**
   - Manage Zone-A pinned prefixes, `CKV2` ring compatibility across multi-turn sessions, and draft-free verification isolation solely against `cyber-llama` `llama-server` (`:8080`) and ABI v7 handles.
4. **`hybrid_model_router` (L2 routing authority):**
   - Route 100% of local inference traffic exclusively to `cyber-llama` (`libllama.so` ABI v7 or `llama-server :8080`); reject any LM Studio endpoint or binary dependency fail-closed (`NODATA:lmstudio-removed`).
5. **`cyber_llama_check_sleep_window` (native fail-closed quiet-hours guard):**
   - Export and invoke `cyber_llama_check_sleep_window` in `cyber-llama` and `hybrid_model_router` before every local dispatch. Between **`21:00` and `09:00` local time**, refuse execution fail-closed with **`NODATA:local-model-forbidden-quiet-hours`**.

## Consequences

- **Positive:** Eliminates third-party LM Studio dependency; hardens quiet-hours compliance natively at the ABI boundary; prevents `K×` KV cache explosion and ShortConv/SSM double-shifting on `LFM2`-class hybrids; pairs latent depth scaling with falsifiable `DoLa-on-Loops` contrast, anti-echo `CoVe`, and pre-registered cut-wires (`CW_42_01..12`) / kill gates (`KG-42-1..8`).
- **Negative:** Raises the `cyber-llama` ABI v7 surface and verification burden (ASan+UBSan, `LFM2` ShortConv parity tests, differential sweeps across `loops=1`, `contrast_beta=0`, `mobilizer=OFF`). Frozen-checkpoint ODE looping carries an unverified ceiling (`MODEL`) and may yield null results on specific models. Local `8 GiB` RX 6600 hardware cannot host `~20 GB` `Inkling 2 Mini` MoE weights (`NODATA:hardware-envelope`).
- **Backout:** Pin `CYBER_LLAMA_LIB` to ABI v6 (`26` symbols), set `max_loops = 1`, `contrast_beta = 0.0`, and `mobilizer = OFF` inside `hybrid_model_router` / `full_weight_mobilizer`, while retaining `cyber_llama_check_sleep_window` and zero-LM-Studio routing unconditionally.

## Evidence

- Frontier recon & primary sources: `plans/recon/R49-looped-transformer-and-full-weight-frontier.md` (`21` primary URLs/arXiv IDs).
- Execution plan, cut-wires & kill gates: `plans/plans/42-DYNAMIC-LOOPED-TRANSFORMER-AND-FULL-WEIGHT-MOBILIZATION.md` (`REQ-42-01..10`, `CW_42_01..12`, `KG-42-1..8`).
- Existing quiet-hours contract in tree: `include/cyber/model_tuning.hpp:84` (`NODATA:local-model-forbidden-quiet-hours`), `include/cyber/runtime.hpp:470-472` (`21:00–09:00` local).
- Frozen baseline receipts (pre-Plan-42): `reports/receipts/lmstudio_ab_bench.jsonl`, `reports/receipts/tier_a_libllama_bench.jsonl`, `reports/receipts/cyber_llama_hpc_sweep.jsonl`, `reports/receipts/daemon_rss.json`.
- Implementation surfaces (observed on disk, Plan 42/44/46/47): `include/cyber/full_weight_mobilizer.hpp`, `src/cognitive/full_weight_mobilizer.cpp`, `tests/test_full_weight_mobilizer.cpp` (local run: `83 passed, 0 failed`); `include/cyber/context_turn_os.hpp`, `src/cognitive/context_turn_os.cpp`, `tests/test_context_turn_os.cpp` (local run: `4702 checks, 0 fails`); `include/cyber/hybrid_model_router.hpp`, `src/control/hybrid_model_router.cpp`, `tests/test_hybrid_model_router.cpp` (local run: `167 checks`); sibling `cyber-llama/src/cyber/looped_transformer.cpp` and `cyber-llama/include/cyber_llama/looped_transformer.hpp` (true two-evaluation `HEUN_RK2_MIDPOINT` = mode 2, alias `RK2_HEUN_MIDPOINT`; tests in `cyber-llama/tests/cyber/test_looped_transformer.cpp`); sibling latent geometry `cyber-llama/include/cyber_llama/latent_geometry.hpp` / `cyber-llama/src/cyber/latent_geometry.cpp` / `cyber-llama/tests/cyber/test_latent_geometry.cpp` (ADR-0044, Plan 47).
- Related ADRs: `ADR-0033`, `ADR-0036`, `ADR-0037`, `ADR-0038`, `ADR-0044`, `ADR-0047`.
