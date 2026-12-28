# ADR-0026: Cross-Model Embedding-Space Bridges (`LATENT-BUS`)

## Status

- **Status:** Accepted (2026-12-21)

## Context

Coupling physics neural operators, sheaf/math specialists, and local GGUF encoders into frozen LLMs through discrete text creates bandwidth bottlenecks, yet raw latent spaces do not align automatically (50× mutual kNN collapse at scale, `vec2vec` OOD `0.01`, `MQuant` W4A8 `-44.12 pp`, `RMSNorm` 36× saturation, `alavi` mod-100 write-back collapse `99.9% -> 22.5%`). Local host has `/home/mike/llama.cpp/build/bin/libllama.so` + on-disk GGUFs and live LM Studio alongside cloud APIs.

## Decision

Adopt a three-tier **Split Read/Write** `LATENT-BUS` architecture (`embedding_bridge`, `specialist_bridge`, `llama_bridge`, `bridge_certify`):

- **Tier-A White-Box (`dlopen("libllama.so")`):** segmented `llama_decode()` with BOS pinned at `pos=0`, FP32 `llama_batch.embd` (`k <= 64`, M-RoPE `pos` stride), `Output RMSNorm` radius match (`[0.85, 1.15]`), `llama_set_adapter_cvec` steering (norm cap `<= 0.15 r_l`, RAII clear), append-only `llama_state_seq_get_data/set_data` KV checkpoints (banning `llama_memory_seq_rm`).
- **Tier-B Gray-Box (HTTP `/v1/embeddings`):** Whitened Orthogonal Procrustes / Ridge `W_a` / Unbalanced Entropic GW-OT aligned local HNSW + `PrefixCache` + GBNF + `logit_bias` + `logprobs`.
- **Tier-C Black-Box (Cloud):** local specialist invariant certificates + Z3/adaptive-conservation write-back firewall; explicitly emits `NODATA:blackbox-provider` for latent injection.
- **Write-Back Firewall (`producer != judge`):** zero raw latent writes to physics/math state; `L5_METROLOGY` certifies against 4 matched controls and 7 kill gates (`G1_NORM..G7_ROOFLINE`) in `include/cyber/bridge_certify.hpp`.

## Consequences

Enables `< 0.25 ms` local specialist reads with `<= 1e-12` conservation drift and `0%` unverified proof writes while maintaining strict honesty across cloud endpoints. Zero build-time dependency on `libllama.so`.

## Evidence

- `include/cyber/embedding_bridge.hpp`
- `include/cyber/specialist_bridge.hpp`
- `include/cyber/llama_bridge.hpp`
- `include/cyber/bridge_certify.hpp`
