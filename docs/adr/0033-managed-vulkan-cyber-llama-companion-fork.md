# ADR-0033: Managed Vulkan `cyber-llama` Companion Fork with Zero Build-Time Coupling

## Status

- **Date:** 2026-12-22
- **Status:** Accepted
- **Deciders:** Architecture / Plans & Recon
- **Confidence:** medium
- **Supersedes:** none

## Context

The 2026-12-21 host probe verified `GPU0 = AMD Radeon RX 6600 (RADV NAVI23)` with Vulkan `1.4.318`, Mesa `25.2.8`, `8,573,157,376 B` VRAM, and both `libvulkan-dev` and `glslc` installed. However, the existing upstream `/home/mike/llama.cpp/build/CMakeCache.txt` is compiled with `GGML_VULKAN:BOOL=OFF` (CPU + OpenBLAS only). Mutating the upstream checkout risks breaking external workflows, and linking `libllama` at build time would bloat `cyber-harness`, couple CI to Vulkan SDK headers, and compromise the `cyberd` `250 MiB` peak RSS budget (measured `227.02 MiB` on `daemon_rss.json`).

## Decision

Maintain local Vulkan-accelerated inference in a **managed sibling fork `cyber-llama`**:

1. Build `cyber-llama` with `-DGGML_VULKAN=ON` targeting the local RX 6600 while leaving upstream `/home/mike/llama.cpp` untouched.
2. Add a thin, auditable C ABI extension header **`cyber_llama_ext.h`** containing exactly **`4` C ABI hooks** in **`<250 LOC`** (version/device probe, segmented batch/embedding hook compliant with `#28902/#28963`, SHA-bound `cvec` hook compliant with `#31457`, and append-only KV checkpoint / spectral-sampler hook compliant with `#22746`).
3. Enforce **zero build-time link dependency** in `cyber-harness`: load `cyber-llama` strictly at runtime via `dlopen` using `CYBER_LLAMA_LIB` (or configured path), verifying ABI magic/version before calling any hook. Missing or incompatible binaries fail closed to `NODATA:cyber-llama-unavailable` with clean fallback to Tier-B/C HTTP.
4. Keep `cyberd` peak RSS `≤ 250 MiB` and RX 6600 VRAM headroom `≥ 512 MiB` (`EXP-38`, `KG-40-3`).

## Consequences

- **Positive:** Unlocks local RX 6600 Vulkan decode and clean Tier-A hooks without polluting upstream `llama.cpp` or introducing build-time coupling in `cyber-harness` / CI.
- **Negative:** Adds a sibling fork maintenance surface (rebases, ABI version checks) and requires runtime parity testing vs CPU+OpenBLAS (`EXP-38`).
- **Backout:** Unset `CYBER_LLAMA_LIB` (or remove the sibling `.so`); `cyber-harness` immediately falls back to Tier-B/C HTTP with zero rebuild required.

## Evidence

- `/home/mike/llama.cpp/build/CMakeCache.txt` (`GGML_VULKAN:BOOL=OFF`, verified 2026-12-22)
- `reports/receipts/daemon_rss.json` (`227.02 MiB ≤ 250 MiB`)
- `plans/recon/R47-syntergic-reasoning-unification-vulkan-llama-and-multifile-benchmarks.md`
- `plans/plans/40-EMBEDDING-SPACE-REASONING-ENGINE-AND-MANAGED-INFERENCE.md` (`REQ-40-17..20`, `CW_40_13..14`, `EXP-38`, `KG-40-3`)
- Companion fork binary & `cyber_llama_ext.h`: `NODATA:vulkan-unbuilt` (tracked under `KG-40-3`)
