# ADR-0035: `cyber-llama` v3 HPC Tuning Profile for Zen+ (`znver1`) Dual-CCX and RX 6600 (`RADV NAVI23`) Vulkan

## Status

- **Date:** 2026-12-22
- **Status:** Accepted
- **Deciders:** Architecture / Plans & Recon
- **Confidence:** medium
- **Supersedes:** none (extends ADR-0033)

## Context

The 2026-12-21 host silicon probe and `cyber-llama` v1 baseline establish the concrete compute envelope on this machine:

- **CPU:** AMD Ryzen 7 2700X Eight-Core Processor (Zen+ `znver1`), `8` physical cores / `16` threads, dual 4-core CCX with split `2 × 8 MiB` L3 cache (`16 MiB` total), L2 `4 MiB` (`8 × 512 KiB`), L1d `256 KiB` (`8 × 32 KiB`), flags: `avx2 fma f16c bmi2 adx sha_ni`.
- **GPU:** AMD Radeon RX 6600 (`RADV NAVI23`, deviceID `0x73ff`), Vulkan `1.4.318`, Mesa `25.2.8`, `8,573,157,376 B` (`7.98 GiB`) total VRAM, `7,728,488,448 B` (`7.20 GiB`) free VRAM, `fp16: 1`, `bf16: 0`, `warp size: 32`, `int dot: 1`, `2750 MHz` boost, PCIe 4.0 x8.
- **Host RAM:** `62.69 GiB` total (`65,733,600 kB`), `HugePages_Total: 0` (not pre-allocated).
- **Verified `cyber-llama` v1 baseline** (commit `ca7f7b7b9`, upstream `b8882`, `libllama.so.0.0.8882`, `libggml-vulkan.so.0.10.0`): GPU `k=256` soft-prefix prefill `170.00 ms` (`1,511.7 tok/s`) vs CPU `3,833.58 ms` (`67.0 tok/s`) = **`22.55x`** speedup; perturbation differential `max|pert-clr|=17.23`.

Default generic builds and unpinned thread pools leave three hardware-specific levers unmeasured: (1) dual-CCX Infinity Fabric cross-die traffic on Zen+ (`2 × 8 MiB` split L3), (2) Navi 23 Vulkan capabilities (`fp16=1`, `bf16=0`, wave32, `int dot=1`, PCIe 4.0 x8) plus KV/batch geometry, and (3) sibling compile flags (`GGML_CPU_REPACK`, `GGML_LTO`, OpenBLAS, `znver1` codegen) isolated from `cyber-harness`'s ADR-0004 runtime-dispatch binary.

## Decision

Define a **`cyber-llama` v3 HPC tuning profile** strictly inside the **isolated sibling fork** (zero build-time coupling to `cyber-harness`, loaded solely via `dlopen` per ADR-0033) and gate every optimization behind live differential sweeps (`TARGET` / `NODATA:sweep-pending` until receipted):

1. **Target sibling build flags (`TARGET` / `NODATA:unmeasured`):**
   - `-DGGML_VULKAN=ON -DGGML_NATIVE=ON -DGGML_CPU_REPACK=ON -DGGML_LTO=ON -DGGML_BLAS=ON -DGGML_BLAS_VENDOR=OpenBLAS -DBUILD_SHARED_LIBS=ON -DCMAKE_BUILD_TYPE=Release`
   - `-march=znver1 -mtune=znver1` scoped **exclusively** to the sibling `cyber-llama` build. `cyber-harness` itself retains ADR-0004 compliance (no global `-mavx2`/`-march=native`, runtime CPUID dispatch only).
   - Never assume `bf16` hardware acceleration (`bf16: 0` on `RADV NAVI23`) or hugetlb backing (`HugePages_Total: 0` → emit `NODATA:hugepages-unconfigured` when requested).
2. **Proposed `v3` C ABI hooks (extending `cyber_llama_ext.h` under ADR-0033 version/magic checks):**
   - `cyber_llama_probe_cpu_ccx_topology` — reports physical cores, SMT threads, CCX count, and split L3 layout (`2 × 8 MiB` on Ryzen 7 2700X).
   - `cyber_llama_apply_ccx_thread_pinning` — applies explicit affinity modes for differential sweeping: **`4` threads (1-CCX local L3)** vs **`8` threads (physical cores, no SMT)** vs **`16` threads (full SMT)**.
   - `cyber_llama_configure_hpc_context` — configures `n_batch`/`n_ubatch`, `flash_attn`, `q8_0` KV cache quantization, `offload_kqv`, `op_offload`, and `kv_unified` (defaulting fail-closed if unsupported on the loaded backend).
3. **Differential sweep receipt & visualization contract:**
   - Every build flag and runtime knob above is evaluated ON vs OFF (or across levels) through the real sibling binary and serialized to **`reports/receipts/cyber_llama_hpc_sweep.jsonl`** (`NODATA:sweep-pending`, `clamped: false`), recording prefill/decode latency & tok/s, VRAM used/free (`≥ 512 MiB` headroom floor), daemon RSS (`≤ 250 MiB` cap), and numerical parity delta vs baseline.
   - Extend the layered SVG + `2×` retina PNG pipeline (ADR-0034) from 8 to **9 charts** by adding **Chart `06`**: `06_cyber_llama_hpc_and_kv_compression.svg/.png`, hash-bound to `cyber_llama_hpc_sweep.jsonl` and `"CKV1"` KV-compression receipts.

## Consequences

- **Positive:** Aligns sibling CPU/Vulkan tuning explicitly to verified Zen+ dual-CCX and RX 6600 silicon constraints (`fp16=1`, `bf16=0`, wave32, `int dot=1`, PCIe 4.0 x8) while keeping `cyber-harness` portable (ADR-0004) and link-decoupled (ADR-0033).
- **Negative:** `-march=znver1 -mtune=znver1` and `-DGGML_NATIVE=ON` tie the compiled sibling `.so` artifact to Zen+ / compatible x86-64 hosts; moving to different silicon requires rebuilding `cyber-llama` and re-running the sweep. Adds `3` C ABI surface points requiring ABI version checks and differential tests.
- **Backout:** Revert to the `cyber-llama` v1 build (`ca7f7b7b9`, unpinned threads, default context config) or unset `CYBER_LLAMA_LIB` to fall back to Tier-B/C HTTP with zero rebuild of `cyber-harness`.

## Evidence

- Host silicon probe (2026-12-21): Ryzen 7 2700X (`znver1`, 8C/16T, `2 × 8 MiB` L3, `4 MiB` L2, `256 KiB` L1d, `avx2 fma f16c bmi2 adx sha_ni`), RX 6600 (`RADV NAVI23` `0x73ff`, Vulkan `1.4.318`, Mesa `25.2.8`, `8,573,157,376 B` total / `7,728,488,448 B` free VRAM, `fp16: 1`, `bf16: 0`, `warp size: 32`, `int dot: 1`, `2750 MHz`, PCIe 4.0 x8), RAM `62.69 GiB` (`65,733,600 kB`, `HugePages_Total: 0`).
- `cyber-llama` v1 baseline (commit `ca7f7b7b9`, upstream `b8882`, `libllama.so.0.0.8882`, `libggml-vulkan.so.0.10.0`): GPU `k=256` soft-prefix prefill `170.00 ms` (`1,511.7 tok/s`) vs CPU `3,833.58 ms` (`67.0 tok/s`) = `22.55x`; perturbation differential `max|pert-clr|=17.23`.
- Related ADRs: `ADR-0004` (no global `-mavx2`), `ADR-0033` (managed Vulkan `cyber-llama` companion fork), `ADR-0034` (layered SVG + `2×` retina PNG report contract).
- Live HPC sweep receipt `reports/receipts/cyber_llama_hpc_sweep.jsonl`: `NODATA:sweep-pending` (owned by sibling sweep execution under `EXP-38` / `KG-40-3`).
- Chart `06` artifact (`06_cyber_llama_hpc_and_kv_compression.svg/.png`): `NODATA:sweep-pending`.
